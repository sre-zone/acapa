CREATE TABLE capture_cases (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  capture_id    INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  title         TEXT    NOT NULL,
  note          TEXT    NOT NULL DEFAULT '',
  created_at_ns INTEGER NOT NULL DEFAULT 0,
  updated_at_ns INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX idx_capture_cases_capture ON capture_cases(capture_id, id);

CREATE TABLE capture_case_alerts (
  case_id  INTEGER NOT NULL REFERENCES capture_cases(id) ON DELETE CASCADE,
  alert_id TEXT    NOT NULL,
  position INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (case_id, alert_id)
) WITHOUT ROWID;

CREATE TABLE capture_audit_events (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  capture_id    INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  actor         TEXT    NOT NULL DEFAULT 'analyst',
  action        TEXT    NOT NULL,
  target        TEXT    NOT NULL DEFAULT '',
  detail        TEXT    NOT NULL DEFAULT '',
  created_at_ns INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX idx_capture_audit_capture ON capture_audit_events(capture_id, id);
