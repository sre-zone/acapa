ALTER TABLE packets ADD COLUMN tcp_flags    INTEGER NOT NULL DEFAULT 0;
ALTER TABLE packets ADD COLUMN tcp_anomalies INTEGER NOT NULL DEFAULT 0;
ALTER TABLE packets ADD COLUMN payload_len  INTEGER NOT NULL DEFAULT 0;
ALTER TABLE packets ADD COLUMN malformed    INTEGER NOT NULL DEFAULT 0;
ALTER TABLE packets ADD COLUMN checksum_bad INTEGER NOT NULL DEFAULT 0;
ALTER TABLE packets ADD COLUMN service      TEXT    NOT NULL DEFAULT '';

CREATE TABLE capture_layers (
  capture_id INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  parent     TEXT    NOT NULL DEFAULT '',
  layer      TEXT    NOT NULL,
  packets    INTEGER NOT NULL DEFAULT 0,
  bytes      INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (capture_id, parent, layer)
) WITHOUT ROWID;

CREATE TABLE capture_hosts (
  capture_id  INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  ip          TEXT    NOT NULL,
  packets     INTEGER NOT NULL DEFAULT 0,
  bytes       INTEGER NOT NULL DEFAULT 0,
  packets_tx  INTEGER NOT NULL DEFAULT 0,
  bytes_tx    INTEGER NOT NULL DEFAULT 0,
  packets_rx  INTEGER NOT NULL DEFAULT 0,
  bytes_rx    INTEGER NOT NULL DEFAULT 0,
  ttl         INTEGER NOT NULL DEFAULT 0,
  first_ts_ns INTEGER NOT NULL DEFAULT 0,
  last_ts_ns  INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (capture_id, ip)
) WITHOUT ROWID;

CREATE TABLE capture_host_macs (
  capture_id INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  ip         TEXT    NOT NULL,
  mac        TEXT    NOT NULL,
  packets    INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (capture_id, ip, mac)
) WITHOUT ROWID;

CREATE TABLE capture_host_ports (
  capture_id INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  ip         TEXT    NOT NULL,
  transport  TEXT    NOT NULL,
  port       INTEGER NOT NULL,
  packets    INTEGER NOT NULL DEFAULT 0,
  bytes      INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (capture_id, ip, transport, port)
) WITHOUT ROWID;

CREATE TABLE capture_arp (
  capture_id  INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  ip          TEXT    NOT NULL,
  mac         TEXT    NOT NULL,
  packets     INTEGER NOT NULL DEFAULT 0,
  first_ts_ns INTEGER NOT NULL DEFAULT 0,
  last_ts_ns  INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (capture_id, ip, mac)
) WITHOUT ROWID;

CREATE TABLE capture_dhcp (
  capture_id INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  seq        INTEGER NOT NULL,
  ts_ns      INTEGER NOT NULL,
  kind       TEXT    NOT NULL DEFAULT '',
  mac        TEXT    NOT NULL DEFAULT '',
  hostname   TEXT    NOT NULL DEFAULT '',
  ip         TEXT    NOT NULL DEFAULT '',
  vendor     TEXT    NOT NULL DEFAULT '',
  PRIMARY KEY (capture_id, seq)
) WITHOUT ROWID;
