CREATE TABLE captures (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  name            TEXT    NOT NULL,
  filename        TEXT    NOT NULL,
  status          TEXT    NOT NULL CHECK (status IN ('queued', 'processing', 'completed', 'failed')),
  error           TEXT    NOT NULL DEFAULT '',
  size            INTEGER NOT NULL DEFAULT 0,
  sha256          TEXT    NOT NULL DEFAULT '',
  format          TEXT    NOT NULL DEFAULT '',
  link_type       INTEGER NOT NULL DEFAULT 0,
  link_type_name  TEXT    NOT NULL DEFAULT '',
  packet_count    INTEGER NOT NULL DEFAULT 0,
  total_bytes     INTEGER NOT NULL DEFAULT 0,
  bytes_read      INTEGER NOT NULL DEFAULT 0,
  first_ts_ns     INTEGER,
  last_ts_ns      INTEGER,
  protocol_stats  TEXT    NOT NULL DEFAULT '[]',
  created_at      TEXT    NOT NULL,
  started_at      TEXT,
  finished_at     TEXT
);

CREATE TABLE packets (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  capture_id  INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  seq         INTEGER NOT NULL,
  ts_ns       INTEGER NOT NULL,
  cap_len     INTEGER NOT NULL,
  wire_len    INTEGER NOT NULL,
  src         TEXT    NOT NULL,
  dst         TEXT    NOT NULL,
  src_mac     TEXT    NOT NULL DEFAULT '',
  dst_mac     TEXT    NOT NULL DEFAULT '',
  src_ip      TEXT    NOT NULL DEFAULT '',
  dst_ip      TEXT    NOT NULL DEFAULT '',
  src_port    INTEGER,
  dst_port    INTEGER,
  network     TEXT    NOT NULL,
  transport   TEXT    NOT NULL,
  protocol    TEXT    NOT NULL,
  info        TEXT    NOT NULL,
  layers      TEXT    NOT NULL
);

CREATE UNIQUE INDEX packets_capture_seq      ON packets(capture_id, seq);
CREATE INDEX        packets_capture_src_ip   ON packets(capture_id, src_ip);
CREATE INDEX        packets_capture_dst_ip   ON packets(capture_id, dst_ip);
CREATE INDEX        packets_capture_src_port ON packets(capture_id, src_port);
CREATE INDEX        packets_capture_dst_port ON packets(capture_id, dst_port);
CREATE INDEX        packets_capture_ts       ON packets(capture_id, ts_ns);
CREATE INDEX        packets_capture_protocol ON packets(capture_id, protocol COLLATE NOCASE, seq);

CREATE TABLE packet_details (
  packet_id INTEGER PRIMARY KEY REFERENCES packets(id) ON DELETE CASCADE,
  tree      TEXT NOT NULL,
  raw       BLOB NOT NULL
);
