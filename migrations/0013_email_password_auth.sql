ALTER TABLE bookings ADD COLUMN email TEXT;
ALTER TABLE partners ADD COLUMN email TEXT;
CREATE TABLE IF NOT EXISTS auth_accounts (
  id TEXT PRIMARY KEY,
  role TEXT NOT NULL CHECK(role IN ('customer','partner','admin')),
  phone TEXT NOT NULL,
  email TEXT NOT NULL,
  password_salt TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'ACTIVE',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_auth_role_phone ON auth_accounts(role,phone);
CREATE UNIQUE INDEX IF NOT EXISTS idx_auth_role_email ON auth_accounts(role,email);
CREATE TABLE IF NOT EXISTS password_reset_tokens (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES auth_accounts(id),
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_password_reset_account ON password_reset_tokens(account_id,used_at);
