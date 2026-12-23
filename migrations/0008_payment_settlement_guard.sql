-- Prevent duplicate webhook deliveries from applying a paid amount more than once.
ALTER TABLE payments ADD COLUMN settlement_applied_at TEXT;
