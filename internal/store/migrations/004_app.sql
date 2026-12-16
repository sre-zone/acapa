ALTER TABLE packets ADD COLUMN dns_qname TEXT NOT NULL DEFAULT '';
ALTER TABLE packets ADD COLUMN dns_qtype TEXT NOT NULL DEFAULT '';
ALTER TABLE packets ADD COLUMN http_method TEXT NOT NULL DEFAULT '';
ALTER TABLE packets ADD COLUMN http_host TEXT NOT NULL DEFAULT '';
ALTER TABLE packets ADD COLUMN http_uri TEXT NOT NULL DEFAULT '';
ALTER TABLE packets ADD COLUMN http_status INTEGER NOT NULL DEFAULT 0;

CREATE TABLE capture_dns_messages (
  capture_id  INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  seq         INTEGER NOT NULL,
  ts_ns       INTEGER NOT NULL,
  src_ip      TEXT    NOT NULL,
  dst_ip      TEXT    NOT NULL,
  id          INTEGER NOT NULL,
  is_response INTEGER NOT NULL DEFAULT 0,
  qname       TEXT    NOT NULL DEFAULT '',
  qtype       TEXT    NOT NULL DEFAULT '',
  rcode       TEXT    NOT NULL DEFAULT '',
  answers     TEXT    NOT NULL DEFAULT '[]',
  PRIMARY KEY (capture_id, seq)
) WITHOUT ROWID;

CREATE TABLE capture_http_messages (
  capture_id     INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  seq            INTEGER NOT NULL,
  ts_ns          INTEGER NOT NULL,
  src_ip         TEXT    NOT NULL,
  dst_ip         TEXT    NOT NULL,
  src_port       INTEGER,
  dst_port       INTEGER,
  is_request     INTEGER NOT NULL DEFAULT 0,
  method         TEXT    NOT NULL DEFAULT '',
  uri            TEXT    NOT NULL DEFAULT '',
  version        TEXT    NOT NULL DEFAULT '',
  host           TEXT    NOT NULL DEFAULT '',
  status_code    INTEGER NOT NULL DEFAULT 0,
  reason         TEXT    NOT NULL DEFAULT '',
  content_type   TEXT    NOT NULL DEFAULT '',
  content_length INTEGER NOT NULL DEFAULT 0,
  user_agent     TEXT    NOT NULL DEFAULT '',
  body_len       INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (capture_id, seq)
) WITHOUT ROWID;
