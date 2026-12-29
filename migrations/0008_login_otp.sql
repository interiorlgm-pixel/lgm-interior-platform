-- Short-lived, single-use OTP challenges for customer, partner and admin authentication.
CREATE TABLE IF NOT EXISTS login_otps (
  id TEXT PRIMARY KEY,
  role TEXT NOT NULL CHECK(role IN ('customer','partner','admin')),
  subject TEXT NOT NULL,
  booking_id TEXT,
  code_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  used_at INTEGER,
  created_at INTEGER NOT NULL,
  request_ip TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_login_otps_subject_created ON login_otps(role, subject, created_at);
CREATE INDEX IF NOT EXISTS idx_login_otps_expiry ON login_otps(expires_at);
