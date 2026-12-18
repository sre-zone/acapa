ALTER TABLE capture_tls_messages ADD COLUMN ja3s TEXT NOT NULL DEFAULT '';
ALTER TABLE capture_tls_messages ADD COLUMN supported_groups TEXT NOT NULL DEFAULT '[]';
ALTER TABLE capture_tls_messages ADD COLUMN signature_algorithms TEXT NOT NULL DEFAULT '[]';
ALTER TABLE capture_tls_messages ADD COLUMN key_exchange TEXT NOT NULL DEFAULT '';
