-- ENISA EU Vulnerability Database. One row per EUVD record that carries a CVE alias;
-- records without one have nothing in `cves` to attach to and are not stored.
CREATE TABLE euvd (
  euvd_id          TEXT PRIMARY KEY,
  cve_id           TEXT NOT NULL,
  description      TEXT,
  date_published   TEXT,
  date_updated     TEXT,
  base_score       REAL,
  base_score_ver   TEXT,
  epss             REAL,
  assigner         TEXT,
  -- Set when ENISA lists the vulnerability as exploited in the wild.
  exploited_since  TEXT,
  raw              TEXT NOT NULL,
  first_seen       TEXT NOT NULL,
  updated_at       TEXT NOT NULL
);
CREATE INDEX euvd_cve ON euvd(cve_id);

-- Flattened from enisaIdProduct[]. Free text as the CNA wrote it, not CPE names.
CREATE TABLE euvd_products (
  euvd_id          TEXT NOT NULL REFERENCES euvd(euvd_id) ON DELETE CASCADE,
  cve_id           TEXT NOT NULL,
  vendor           TEXT NOT NULL,
  product          TEXT NOT NULL,
  product_version  TEXT
);
CREATE INDEX euvd_products_cve ON euvd_products(cve_id);
