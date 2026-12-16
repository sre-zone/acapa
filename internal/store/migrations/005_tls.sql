ALTER TABLE packets ADD COLUMN tls_sni TEXT NOT NULL DEFAULT '';
ALTER TABLE packets ADD COLUMN tls_version TEXT NOT NULL DEFAULT '';

CREATE TABLE capture_tls_messages (
  capture_id      INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  seq             INTEGER NOT NULL,
  ts_ns           INTEGER NOT NULL,
  src_ip          TEXT    NOT NULL,
  dst_ip          TEXT    NOT NULL,
  src_port        INTEGER,
  dst_port        INTEGER,
  is_client       INTEGER NOT NULL DEFAULT 0,
  sni             TEXT    NOT NULL DEFAULT '',
  version         TEXT    NOT NULL DEFAULT '',
  cipher_suites   TEXT    NOT NULL DEFAULT '[]',
  selected_cipher TEXT    NOT NULL DEFAULT '',
  alpn            TEXT    NOT NULL DEFAULT '',
  ja3             TEXT    NOT NULL DEFAULT '',
  ja4             TEXT    NOT NULL DEFAULT '',
  PRIMARY KEY (capture_id, seq)
) WITHOUT ROWID;

CREATE TABLE capture_certs (
  capture_id             INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  sha256                 TEXT    NOT NULL,
  seq                    INTEGER NOT NULL,
  ts_ns                  INTEGER NOT NULL,
  subject                TEXT    NOT NULL DEFAULT '',
  subject_cn             TEXT    NOT NULL DEFAULT '',
  issuer                 TEXT    NOT NULL DEFAULT '',
  issuer_cn              TEXT    NOT NULL DEFAULT '',
  serial                 TEXT    NOT NULL DEFAULT '',
  not_before_ns          INTEGER NOT NULL DEFAULT 0,
  not_after_ns           INTEGER NOT NULL DEFAULT 0,
  signature_algorithm    TEXT    NOT NULL DEFAULT '',
  public_key_algorithm   TEXT    NOT NULL DEFAULT '',
  key_bits               INTEGER NOT NULL DEFAULT 0,
  self_signed            INTEGER NOT NULL DEFAULT 0,
  sans                   TEXT    NOT NULL DEFAULT '[]',
  der                    BLOB    NOT NULL,
  PRIMARY KEY (capture_id, sha256)
) WITHOUT ROWID;
