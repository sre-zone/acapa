CREATE TABLE intel_mmdb (
  kind TEXT PRIMARY KEY,
  filename TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  database_type TEXT NOT NULL,
  build_epoch INTEGER NOT NULL DEFAULT 0,
  imported_at TEXT NOT NULL,
  data BLOB NOT NULL
) WITHOUT ROWID;
