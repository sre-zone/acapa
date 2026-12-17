CREATE TABLE capture_alert_triage (
  capture_id    INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  alert_id      TEXT    NOT NULL,
  status        TEXT    NOT NULL DEFAULT 'pending',
  note          TEXT    NOT NULL DEFAULT '',
  updated_at_ns INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (capture_id, alert_id)
) WITHOUT ROWID;

CREATE TABLE capture_suppressions (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  capture_id    INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  rule_id       TEXT    NOT NULL,
  value         TEXT    NOT NULL DEFAULT '',
  note          TEXT    NOT NULL DEFAULT '',
  created_at_ns INTEGER NOT NULL DEFAULT 0
);

CREATE UNIQUE INDEX idx_capture_suppressions_unique ON capture_suppressions(capture_id, rule_id, value);
CREATE INDEX idx_capture_suppressions_capture ON capture_suppressions(capture_id, id);
