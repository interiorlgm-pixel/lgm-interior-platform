-- Store customer-selected site visit date and time; reserve each slot once.
ALTER TABLE bookings ADD COLUMN appointment_date TEXT;
ALTER TABLE bookings ADD COLUMN appointment_slot TEXT;
ALTER TABLE bookings ADD COLUMN request_type TEXT NOT NULL DEFAULT 'SITE_VISIT';
CREATE UNIQUE INDEX IF NOT EXISTS idx_bookings_reserved_slot
ON bookings(appointment_date, appointment_slot)
WHERE appointment_date IS NOT NULL AND appointment_slot IS NOT NULL AND status <> 'CANCELLED';
