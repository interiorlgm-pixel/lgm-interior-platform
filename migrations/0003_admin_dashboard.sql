PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS admin_sessions (
 id TEXT PRIMARY KEY,
 token_hash TEXT NOT NULL UNIQUE,
 expires_at TEXT NOT NULL,
 revoked_at TEXT,
 created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_expiry ON admin_sessions(expires_at);
ALTER TABLE quotations ADD COLUMN discount_paise INTEGER NOT NULL DEFAULT 0;
