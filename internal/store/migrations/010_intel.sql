CREATE TABLE intel_iocs (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  kind       TEXT    NOT NULL DEFAULT '',
  value      TEXT    NOT NULL,
  note       TEXT    NOT NULL DEFAULT '',
  created_at TEXT    NOT NULL
);

CREATE INDEX idx_intel_iocs_value ON intel_iocs(value);

CREATE TABLE intel_allowlist (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  kind       TEXT    NOT NULL DEFAULT '',
  value      TEXT    NOT NULL,
  note       TEXT    NOT NULL DEFAULT '',
  created_at TEXT    NOT NULL
);

CREATE INDEX idx_intel_allowlist_value ON intel_allowlist(value);

CREATE TABLE intel_geo (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  cidr         TEXT    NOT NULL,
  country      TEXT    NOT NULL DEFAULT '',
  country_code TEXT    NOT NULL DEFAULT '',
  asn          TEXT    NOT NULL DEFAULT '',
  org          TEXT    NOT NULL DEFAULT '',
  created_at   TEXT    NOT NULL
);

CREATE INDEX idx_intel_geo_cidr ON intel_geo(cidr);
