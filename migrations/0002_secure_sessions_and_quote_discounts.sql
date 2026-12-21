-- Secure login throttling and quotation discount ledger
ALTER TABLE quotations ADD COLUMN discount_type TEXT NOT NULL DEFAULT 'NONE';
ALTER TABLE quotations ADD COLUMN discount_value REAL NOT NULL DEFAULT 0;
ALTER TABLE quotations ADD COLUMN discount_amount_paise INTEGER NOT NULL DEFAULT 0;
ALTER TABLE quotations ADD COLUMN final_amount_paise INTEGER NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS auth_attempts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  identifier TEXT NOT NULL,
  attempted_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_attempts_identifier_time ON auth_attempts(identifier, attempted_at);
