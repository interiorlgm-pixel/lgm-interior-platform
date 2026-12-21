PRAGMA foreign_keys=OFF;
ALTER TABLE payments RENAME TO payments_legacy;
CREATE TABLE payments (
 id TEXT PRIMARY KEY,
 booking_id TEXT,
 partner_application_id TEXT,
 purpose TEXT NOT NULL,
 amount_paise INTEGER NOT NULL,
 provider TEXT,
 provider_order_id TEXT,
 provider_payment_id TEXT,
 status TEXT NOT NULL DEFAULT 'CREATED',
 paid_at TEXT,
 created_at TEXT NOT NULL,
 FOREIGN KEY(booking_id) REFERENCES bookings(id),
 FOREIGN KEY(partner_application_id) REFERENCES partner_applications(id)
);
INSERT INTO payments(id,booking_id,purpose,amount_paise,provider,provider_order_id,provider_payment_id,status,paid_at,created_at)
SELECT id,booking_id,purpose,amount_paise,provider,provider_order_id,provider_payment_id,status,paid_at,created_at FROM payments_legacy;
DROP TABLE payments_legacy;
CREATE INDEX idx_payments_booking ON payments(booking_id);
CREATE INDEX idx_payments_partner_application ON payments(partner_application_id);
PRAGMA foreign_keys=ON;