CREATE TABLE capture_tls_keys (
  capture_id    INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  label         TEXT    NOT NULL,
  client_random TEXT    NOT NULL,
  secret        TEXT    NOT NULL,
  source        TEXT    NOT NULL DEFAULT '',
  PRIMARY KEY (capture_id, label, client_random)
) WITHOUT ROWID;
