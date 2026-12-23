-- Add a dedicated throttling window for Admin password attempts.
-- The source IP is stored only as a one-way SHA-256 digest.
CREATE TABLE IF NOT EXISTS admin_login_limits (
  ip_hash TEXT PRIMARY KEY,
  window_started_at TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0
);
