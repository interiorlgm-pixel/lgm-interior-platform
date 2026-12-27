CREATE UNIQUE INDEX IF NOT EXISTS idx_reviews_one_per_booking ON reviews(booking_id);
CREATE INDEX IF NOT EXISTS idx_reviews_partner ON reviews(partner_id, created_at);
