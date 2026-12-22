ALTER TABLE partners ADD COLUMN pin_hash TEXT;
CREATE TABLE IF NOT EXISTS partner_sessions (
 id TEXT PRIMARY KEY,
 partner_id TEXT NOT NULL,
 token_hash TEXT NOT NULL UNIQUE,
 expires_at TEXT NOT NULL,
 revoked_at TEXT,
 created_at TEXT NOT NULL,
 FOREIGN KEY(partner_id) REFERENCES partners(id)
);
CREATE INDEX IF NOT EXISTS idx_partner_sessions_partner ON partner_sessions(partner_id);
CREATE INDEX IF NOT EXISTS idx_partner_sessions_expiry ON partner_sessions(expires_at);
CREATE TABLE IF NOT EXISTS partner_login_limits (
 ip_hash TEXT PRIMARY KEY,
 window_started_at TEXT NOT NULL,
 attempts INTEGER NOT NULL DEFAULT 0
);
