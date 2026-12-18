ALTER TABLE capture_suppressions ADD COLUMN match_type TEXT NOT NULL DEFAULT 'entity';
ALTER TABLE capture_suppressions ADD COLUMN expires_at_ns INTEGER NOT NULL DEFAULT 0;
DROP INDEX idx_capture_suppressions_unique;
CREATE UNIQUE INDEX idx_capture_suppressions_unique ON capture_suppressions(capture_id, rule_id, match_type, value);
