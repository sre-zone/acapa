CREATE TABLE capture_intel_verdicts (
  capture_id    INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  kind          TEXT    NOT NULL,
  value         TEXT    NOT NULL,
  verdict       TEXT    NOT NULL,
  note          TEXT    NOT NULL DEFAULT '',
  updated_at_ns INTEGER NOT NULL,
  PRIMARY KEY (capture_id, kind, value)
) WITHOUT ROWID;
