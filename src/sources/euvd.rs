//! ENISA EU Vulnerability Database (EUVD) ingest.
//!
//! EUVD republishes CVEs with the CNA's own vendor/product names, which exist from the
//! moment a CVE is published, days before NVD's CPE analysis. It also flags exploited
//! vulnerabilities independently of CISA. Both feed the matcher; see `matcher::evaluate`.
//!
//! Verified against the live API on 2026-12-06:
//!
//! - `GET /api/search?fromUpdatedDate=YYYY-MM-DD&toUpdatedDate=YYYY-MM-DD&page=N&size=100`
//!   needs no key and answers `{"items": [...], "total": n}`.
//! - `size` is capped at 100 server-side; a larger value silently returns 100.
//! - `page` is zero-based, and a page past the end is an empty `items`.
//! - Results are ordered by `dateUpdated`, newest first. A record updated mid-sync moves
//!   to the front, which can repeat an item across pages but never skip one.
//! - Both date bounds are inclusive and day-granular, and timestamps carry no offset. The
//!   window therefore re-reads the day before the stored cursor and reaches a day past
//!   today, so a timezone mismatch costs duplicates rather than gaps.
//! - No conditional-request headers are sent (`Cache-Control: no-store`), so every poll
//!   re-reads its window. At ~700-1500 updates a day that is a few dozen requests.

use super::model::{EuvdPage, EuvdRecord};
use super::retry::{self, Attempt, Policy};
use super::retry_after;
use crate::config::EuvdSettings;
use crate::db::{queries, Db};
use anyhow::{Context, Result};
use jiff::{civil::Date, tz::TimeZone, Timestamp, ToSpan};
use reqwest::{Client, StatusCode};
use std::time::Duration;

pub const SOURCE: &str = "euvd";

/// The server's own cap on `size`.
const PAGE_SIZE: usize = 100;

/// A window this deep is a misconfiguration (a `backfill_from` of years), not a sync.
const MAX_PAGES: usize = 2_000;

/// Courtesy gap between page requests. ENISA documents no rate limit; this keeps a
/// baseline from hammering a public service.
const PAGE_GAP: Duration = Duration::from_millis(250);

#[derive(Debug, Default, PartialEq)]
pub struct SyncOutcome {
    /// Records received, before deduplication.
    pub fetched: usize,
    /// CVE ids worth re-matching: first seen, products changed, or newly exploited.
    pub changed: Vec<String>,
    /// True on the first successful sync. Callers record matches without alerting.
    pub baseline: bool,
    /// The `fromUpdatedDate` that was used.
    pub from: String,
}

pub struct EuvdClient {
    http: Client,
    base_url: String,
    policy: Policy,
    page_gap: Duration,
}

impl EuvdClient {
    pub fn new(http: Client, base_url: impl Into<String>) -> Self {
        Self {
            http,
            base_url: base_url.into().trim_end_matches('/').to_string(),
            policy: Policy::default(),
            page_gap: PAGE_GAP,
        }
    }

    async fn fetch_page(&self, from: Date, to: Date, page: usize) -> Result<EuvdPage> {
        let url = format!("{}/search", self.base_url);
        let query = [
            ("fromUpdatedDate", from.to_string()),
            ("toUpdatedDate", to.to_string()),
            ("page", page.to_string()),
            ("size", PAGE_SIZE.to_string()),
        ];
        retry::run(self.policy, "euvd fetch", |_attempt| {
            let req = self.http.get(&url).query(&query);
            async move {
                let resp = match req.send().await {
                    Ok(r) => r,
                    Err(e) => return (Attempt::Retry(e.into()), None),
                };
                let status = resp.status();
                let hint = retry_after(resp.headers());
                if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS {
                    return (Attempt::Retry(anyhow::anyhow!("EUVD returned {status}")), hint);
                }
                if !status.is_success() {
                    return (Attempt::Fatal(anyhow::anyhow!("EUVD returned {status}")), None);
                }
                let body = match resp.bytes().await {
                    Ok(b) => b,
                    Err(e) => return (Attempt::Retry(e.into()), None),
                };
                // A truncated or HTML error body is a transport problem worth retrying.
                match serde_json::from_slice::<EuvdPage>(&body) {
                    Ok(p) => (Attempt::Done(p), None),
                    Err(e) => (
                        Attempt::Retry(anyhow::Error::new(e).context("parsing an EUVD page")),
                        None,
                    ),
                }
            }
        })
        .await
    }

    /// Every record updated within `[from, to]`, across all pages.
    pub async fn fetch_window(&self, from: Date, to: Date) -> Result<Vec<EuvdRecord>> {
        let mut out = Vec::new();
        for page in 0.. {
            if page >= MAX_PAGES {
                anyhow::bail!(
                    "EUVD window {from}..{to} exceeds {MAX_PAGES} pages; \
                     shorten euvd.backfill_from or --since"
                );
            }
            if page > 0 {
                tokio::time::sleep(self.page_gap).await;
            }
            let p = self
                .fetch_page(from, to, page)
                .await
                .with_context(|| format!("EUVD page {page} of {from}..{to}"))?;
            let n = p.items.len();
            out.extend(p.items);
            if n < PAGE_SIZE || out.len() >= p.total {
                break;
            }
        }
        Ok(out)
    }
}

fn today_utc() -> Date {
    Timestamp::now().to_zoned_datetime(TimeZone::UTC).date()
}

/// Fetches everything updated since the stored cursor and stores it.
///
/// `since` overrides the cursor (the CLI's `--since`). The whole window is fetched before
/// anything is written, so an interrupted sync leaves no record stored-but-unmatched: the
/// next run simply fetches the window again.
pub async fn sync(
    db: &Db,
    client: &EuvdClient,
    settings: &EuvdSettings,
    since: Option<Timestamp>,
) -> Result<SyncOutcome> {
    let stored = db
        .call(|c| queries::get_sync_state(c, SOURCE))
        .await
        .context("reading the EUVD sync watermark")?;
    db.call(|c| queries::mark_sync_attempt(c, SOURCE)).await?;

    let baseline = stored.last_success.is_none();
    let today = today_utc();
    let from = match (since, stored.cursor.as_deref()) {
        (Some(ts), _) => ts.to_zoned_datetime(TimeZone::UTC).date(),
        (None, Some(cursor)) => cursor
            .parse::<Date>()
            .with_context(|| format!("stored EUVD cursor `{cursor}` is not a date"))?
            .checked_sub(1.day())?,
        (None, None) => crate::timeutil::parse_start(&settings.backfill_from, Timestamp::now())
            .context("euvd.backfill_from")?
            .to_zoned_datetime(TimeZone::UTC)
            .date(),
    };
    let to = today.checked_add(1.day())?;

    let records = match client.fetch_window(from, to).await {
        Ok(r) => r,
        Err(e) => {
            let msg = format!("{e:#}");
            db.call(move |c| queries::mark_sync_error(c, SOURCE, &msg)).await?;
            return Err(e);
        }
    };
    let fetched = records.len();
    let changed = db
        .call(move |c| queries::upsert_euvd(c, &records))
        .await
        .context("storing EUVD records")?;

    // The cursor is the day this sync started, not `to`: the next run must still re-read
    // today, which is not over yet.
    let cursor = today.to_string();
    db.call(move |c| queries::mark_sync_success(c, SOURCE, Some(&cursor), None))
        .await?;

    tracing::info!(%from, %to, fetched, changed = changed.len(), "EUVD window stored");
    Ok(SyncOutcome {
        fetched,
        changed,
        baseline,
        from: from.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const FIXTURE: &str = include_str!("../../tests/fixtures/euvd_page.json");

    fn client(server: &MockServer) -> EuvdClient {
        let mut c = EuvdClient::new(
            super::super::http_client().unwrap(),
            format!("{}/api/", server.uri()),
        );
        c.policy = Policy {
            max_attempts: 3,
            base: Duration::from_millis(1),
            cap: Duration::from_millis(5),
        };
        c.page_gap = Duration::ZERO;
        c
    }

    fn settings() -> EuvdSettings {
        crate::config::Settings::default().euvd
    }

    /// Formats a timestamp the way EUVD does: `"Dec 6, 2026, 9:39:09 PM"`.
    fn euvd_date(ts: Timestamp) -> String {
        ts.to_zoned_datetime(TimeZone::UTC).strftime("%b %-d, %Y, %-I:%M:%S %p").to_string()
    }

    fn record(id: &str, cve: &str, published: Timestamp, exploited: bool) -> serde_json::Value {
        let mut r = serde_json::json!({
            "id": id,
            "description": "Heap overflow in NGINX Open Source.",
            "datePublished": euvd_date(published),
            "dateUpdated": euvd_date(published),
            "baseScore": 8.1,
            "aliases": format!("GHSA-xxxx-yyyy-zzzz\n{cve}\n"),
            "enisaIdProduct": [
                {"product": {"name": "NGINX Open Source", "vendor": {"name": "F5"}},
                 "product_version": "0 <1.27.3"}
            ]
        });
        if exploited {
            r["exploitedSince"] = euvd_date(published).into();
        }
        r
    }

    #[tokio::test]
    async fn stores_the_real_page_shape_and_reports_first_sightings() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/search"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(FIXTURE, "application/json"))
            .mount(&server)
            .await;

        let db = Db::open_in_memory().unwrap();
        let out = sync(&db, &client(&server), &settings(), None).await.unwrap();
        assert!(out.baseline);
        assert_eq!(out.fetched, 4);

        let (euvd, products) = db
            .call(|c| Ok((queries::count(c, "euvd")?, queries::count(c, "euvd_products")?)))
            .await
            .unwrap();
        assert_eq!(euvd, 4, "every fixture record carries a CVE alias");
        // The exploited record has no product list, as is common on the live API.
        assert!(products >= 3, "{products}");

        // The fixture's records are months old, so none may become a placeholder except
        // the exploited one; the others only enrich CVEs NVD already stored.
        let placeholders = db
            .call(|c| {
                Ok(c.query_row("SELECT COUNT(*) FROM cves WHERE placeholder = 1", [], |r| {
                    r.get::<_, i64>(0)
                })?)
            })
            .await
            .unwrap();
        assert_eq!(placeholders, 1);
        assert_eq!(out.changed.len(), 1, "only ids present in `cves` are worth matching");

        let st = db.call(|c| queries::get_sync_state(c, SOURCE)).await.unwrap();
        assert_eq!(st.cursor.as_deref(), Some(today_utc().to_string().as_str()));
    }

    #[tokio::test]
    async fn pages_until_the_total_is_reached() {
        let server = MockServer::start().await;
        let now = Timestamp::now();
        let page = |ids: std::ops::Range<usize>| {
            let items: Vec<_> = ids
                .map(|i| record(&format!("EUVD-2026-{i}"), &format!("CVE-2026-{i}"), now, false))
                .collect();
            serde_json::json!({"items": items, "total": 150})
        };
        Mock::given(method("GET"))
            .and(path("/api/search"))
            .and(query_param("page", "0"))
            .and(query_param("size", "100"))
            .respond_with(ResponseTemplate::new(200).set_body_json(page(0..100)))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/search"))
            .and(query_param("page", "1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(page(100..150)))
            .mount(&server)
            .await;

        let db = Db::open_in_memory().unwrap();
        let out = sync(&db, &client(&server), &settings(), None).await.unwrap();
        assert_eq!(out.fetched, 150);
        assert_eq!(out.changed.len(), 150, "recent records become placeholders and match");
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn a_resync_reports_only_what_changed() {
        let server = MockServer::start().await;
        let now = Timestamp::now();
        let first = serde_json::json!({"items": [
            record("EUVD-2026-1", "CVE-2026-1", now, false),
            record("EUVD-2026-2", "CVE-2026-2", now, false),
        ], "total": 2});
        // Second poll: record 1 untouched, record 2 newly exploited.
        let second = serde_json::json!({"items": [
            record("EUVD-2026-1", "CVE-2026-1", now, false),
            record("EUVD-2026-2", "CVE-2026-2", now, true),
        ], "total": 2});
        Mock::given(method("GET"))
            .and(path("/api/search"))
            .respond_with(ResponseTemplate::new(200).set_body_json(first))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/search"))
            .respond_with(ResponseTemplate::new(200).set_body_json(second))
            .mount(&server)
            .await;

        let db = Db::open_in_memory().unwrap();
        let c = client(&server);
        let a = sync(&db, &c, &settings(), None).await.unwrap();
        assert_eq!(a.changed, vec!["CVE-2026-1", "CVE-2026-2"]);

        let b = sync(&db, &c, &settings(), None).await.unwrap();
        assert!(!b.baseline, "only the first sync is a baseline");
        assert_eq!(b.changed, vec!["CVE-2026-2"]);
        assert!(db.call(|c| queries::is_euvd_exploited(c, "CVE-2026-2")).await.unwrap());

        // The resync re-reads from the day before the cursor.
        let reqs = server.received_requests().await.unwrap();
        let from = reqs[1]
            .url
            .query_pairs()
            .find(|(k, _)| k == "fromUpdatedDate")
            .map(|(_, v)| v.into_owned());
        assert_eq!(from, Some(today_utc().checked_sub(1.day()).unwrap().to_string()));
    }

    #[tokio::test]
    async fn a_failed_page_stores_nothing_and_keeps_the_watermark() {
        let server = MockServer::start().await;
        let now = Timestamp::now();
        let items: Vec<_> = (0..100)
            .map(|i| record(&format!("EUVD-2026-{i}"), &format!("CVE-2026-{i}"), now, false))
            .collect();
        Mock::given(method("GET"))
            .and(path("/api/search"))
            .and(query_param("page", "0"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"items": items, "total": 150})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/search"))
            .and(query_param("page", "1"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;

        let db = Db::open_in_memory().unwrap();
        let err = sync(&db, &client(&server), &settings(), None).await.unwrap_err();
        assert!(format!("{err:#}").contains("gave up after 3"), "{err:#}");

        assert_eq!(db.call(|c| queries::count(c, "euvd")).await.unwrap(), 0);
        let st = db.call(|c| queries::get_sync_state(c, SOURCE)).await.unwrap();
        assert!(st.cursor.is_none() && st.last_success.is_none());
        assert!(st.last_error.is_some());
    }

    #[tokio::test]
    async fn a_client_error_is_fatal_and_not_retried() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/search"))
            .respond_with(ResponseTemplate::new(400))
            .mount(&server)
            .await;
        let db = Db::open_in_memory().unwrap();
        let err = sync(&db, &client(&server), &settings(), None).await.unwrap_err();
        assert!(format!("{err:#}").contains("400"));
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn an_nvd_row_is_never_downgraded_to_a_placeholder() {
        let server = MockServer::start().await;
        let body = serde_json::json!({"items": [
            record("EUVD-2026-9", "CVE-2026-9", Timestamp::now(), false)
        ], "total": 1});
        Mock::given(method("GET"))
            .and(path("/api/search"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;

        let db = Db::open_in_memory().unwrap();
        db.call(|c| {
            c.execute(
                "INSERT INTO cves (id, published, last_modified, description, raw,
                                   first_seen, updated_at)
                 VALUES ('CVE-2026-9', '2026-01-01T00:00:00.000', '2026-01-01T00:00:00.000',
                         'from NVD', '{}', 'now', 'now')",
                [],
            )?;
            Ok(())
        })
        .await
        .unwrap();
        sync(&db, &client(&server), &settings(), None).await.unwrap();

        let (descr, placeholder) = db
            .call(|c| {
                Ok(c.query_row(
                    "SELECT description, placeholder FROM cves WHERE id = 'CVE-2026-9'",
                    [],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
                )?)
            })
            .await
            .unwrap();
        assert_eq!((descr.as_str(), placeholder), ("from NVD", 0));
    }
}
