CREATE TABLE capture_credentials (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  capture_id  INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  seq         INTEGER NOT NULL,
  ts_ns       INTEGER NOT NULL,
  src_ip      TEXT    NOT NULL,
  dst_ip      TEXT    NOT NULL,
  src_port    INTEGER,
  dst_port    INTEGER,
  source      TEXT    NOT NULL DEFAULT '',
  username    TEXT    NOT NULL DEFAULT '',
  password    TEXT    NOT NULL DEFAULT '',
  token       TEXT    NOT NULL DEFAULT '',
  detail      TEXT    NOT NULL DEFAULT ''
);

CREATE INDEX idx_capture_credentials_capture_seq ON capture_credentials(capture_id, seq);

CREATE TABLE capture_files (
  capture_id   INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  sha256       TEXT    NOT NULL,
  seq          INTEGER NOT NULL,
  ts_ns        INTEGER NOT NULL,
  source       TEXT    NOT NULL DEFAULT '',
  filename     TEXT    NOT NULL DEFAULT '',
  content_type TEXT    NOT NULL DEFAULT '',
  size         INTEGER NOT NULL DEFAULT 0,
  magic        TEXT    NOT NULL DEFAULT '',
  data         BLOB    NOT NULL,
  PRIMARY KEY (capture_id, sha256)
) WITHOUT ROWID;
