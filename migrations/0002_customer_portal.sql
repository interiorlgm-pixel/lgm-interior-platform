PRAGMA foreign_keys=ON;

-- Customer portal access uses the registered mobile number + Booking ID.
-- Store only a hash of the opaque session token; never store the raw token.
CREATE TABLE IF NOT EXISTS customer_sessions (
  id TEXT PRIMARY KEY,
  booking_id TEXT NOT NULL,
  phone TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY (booking_id) REFERENCES bookings(id)
);
CREATE INDEX IF NOT EXISTS idx_customer_sessions_booking ON customer_sessions(booking_id);
CREATE INDEX IF NOT EXISTS idx_customer_sessions_expiry ON customer_sessions(expires_at);

CREATE TABLE IF NOT EXISTS project_updates (
  id TEXT PRIMARY KEY,
  booking_id TEXT NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  visible_to_customer INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  FOREIGN KEY (booking_id) REFERENCES bookings(id)
);
CREATE INDEX IF NOT EXISTS idx_project_updates_booking ON project_updates(booking_id, created_at);

CREATE TABLE IF NOT EXISTS invoices (
  id TEXT PRIMARY KEY,
  booking_id TEXT NOT NULL,
  invoice_number TEXT NOT NULL UNIQUE,
  subtotal_paise INTEGER NOT NULL DEFAULT 0,
  tax_paise INTEGER NOT NULL DEFAULT 0,
  total_paise INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'ISSUED',
  issued_at TEXT NOT NULL,
  FOREIGN KEY (booking_id) REFERENCES bookings(id)
);
CREATE INDEX IF NOT EXISTS idx_invoices_booking ON invoices(booking_id, issued_at);

-- Audit trail for customer-visible document and project changes.
CREATE INDEX IF NOT EXISTS idx_quotations_booking_created ON quotations(booking_id, created_at);
CREATE INDEX IF NOT EXISTS idx_payments_booking_created ON payments(booking_id, created_at);

-- Login throttling: keep only a one-way hash of the client IP.
CREATE TABLE IF NOT EXISTS customer_login_limits (
  ip_hash TEXT PRIMARY KEY,
  window_started_at TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0
);
