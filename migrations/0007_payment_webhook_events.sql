PRAGMA foreign_keys=ON;
-- Razorpay webhook events are idempotent: a provider event ID is processed once.
CREATE TABLE IF NOT EXISTS payment_webhook_events (
  provider_event_id TEXT PRIMARY KEY,
  provider TEXT NOT NULL,
  event_type TEXT NOT NULL,
  processing_status TEXT NOT NULL DEFAULT 'RECEIVED'
    CHECK(processing_status IN ('RECEIVED','PROCESSED','FAILED')),
  created_at TEXT NOT NULL,
  processed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_payment_webhook_status
  ON payment_webhook_events(processing_status, created_at);
