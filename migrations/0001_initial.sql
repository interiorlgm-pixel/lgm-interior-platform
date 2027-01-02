PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS bookings (
 id TEXT PRIMARY KEY, customer_name TEXT NOT NULL, phone TEXT NOT NULL,
 service TEXT NOT NULL, area TEXT NOT NULL, address TEXT NOT NULL, details TEXT,
 status TEXT NOT NULL DEFAULT 'NEW_BOOKING', assigned_partner_id TEXT,
 visit_fee_status TEXT NOT NULL DEFAULT 'UNPAID', quotation_amount_paise INTEGER,
 labour_amount_paise INTEGER, material_amount_paise INTEGER,
 advance_paid_paise INTEGER NOT NULL DEFAULT 0, milestone_paid_paise INTEGER NOT NULL DEFAULT 0,
 final_paid_paise INTEGER NOT NULL DEFAULT 0, customer_otp_hash TEXT,
 created_at TEXT NOT NULL, updated_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_bookings_phone ON bookings(phone);
CREATE INDEX IF NOT EXISTS idx_bookings_status ON bookings(status);
CREATE TABLE IF NOT EXISTS partner_applications (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, phone TEXT NOT NULL, experience INTEGER DEFAULT 0,
 skill TEXT NOT NULL, area TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'APPLIED',
 interview_notes TEXT, joining_fee_status TEXT NOT NULL DEFAULT 'NOT_DUE',
 created_at TEXT NOT NULL, reviewed_at TEXT
);
CREATE TABLE IF NOT EXISTS partners (
 id TEXT PRIMARY KEY, application_id TEXT NOT NULL, name TEXT NOT NULL, phone TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'ACTIVE', pin_hash TEXT, bank_or_upi_encrypted TEXT, payout_verified INTEGER NOT NULL DEFAULT 0,
 created_at TEXT NOT NULL, FOREIGN KEY(application_id) REFERENCES partner_applications(id)
);
CREATE TABLE IF NOT EXISTS quotations (
 id TEXT PRIMARY KEY, booking_id TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1,
 labour_amount_paise INTEGER NOT NULL DEFAULT 0, material_amount_paise INTEGER NOT NULL DEFAULT 0,
 tax_amount_paise INTEGER NOT NULL DEFAULT 0, discount_paise INTEGER NOT NULL DEFAULT 0, total_amount_paise INTEGER NOT NULL,
 terms TEXT, status TEXT NOT NULL DEFAULT 'DRAFT', approved_at TEXT, created_at TEXT NOT NULL,
 FOREIGN KEY(booking_id) REFERENCES bookings(id)
);
CREATE TABLE IF NOT EXISTS payments (
 id TEXT PRIMARY KEY, booking_id TEXT NOT NULL, purpose TEXT NOT NULL,
 amount_paise INTEGER NOT NULL, provider TEXT, provider_order_id TEXT, provider_payment_id TEXT,
 status TEXT NOT NULL DEFAULT 'CREATED', paid_at TEXT, created_at TEXT NOT NULL,
 FOREIGN KEY(booking_id) REFERENCES bookings(id)
);
CREATE TABLE IF NOT EXISTS partner_settlements (
 id TEXT PRIMARY KEY, booking_id TEXT NOT NULL, partner_id TEXT NOT NULL,
 labour_amount_paise INTEGER NOT NULL, material_amount_paise INTEGER NOT NULL DEFAULT 0,
 commission_rate REAL NOT NULL DEFAULT 0.20, commission_paise INTEGER NOT NULL,
 payout_paise INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'PENDING', created_at TEXT NOT NULL,
 FOREIGN KEY(booking_id) REFERENCES bookings(id), FOREIGN KEY(partner_id) REFERENCES partners(id)
);
CREATE TABLE IF NOT EXISTS reviews (
 id TEXT PRIMARY KEY, booking_id TEXT NOT NULL, partner_id TEXT NOT NULL,
 stars INTEGER NOT NULL CHECK(stars BETWEEN 1 AND 5), comment TEXT, created_at TEXT NOT NULL,
 FOREIGN KEY(booking_id) REFERENCES bookings(id)
);
CREATE TABLE IF NOT EXISTS audit_log (
 id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT NOT NULL, action TEXT NOT NULL,
 entity_type TEXT NOT NULL, entity_id TEXT NOT NULL, details TEXT, created_at TEXT NOT NULL
);
