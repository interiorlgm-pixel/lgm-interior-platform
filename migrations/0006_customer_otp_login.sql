-- Customer OTP authentication is provided by MSG91; sessions are signed by SESSION_SECRET.
CREATE INDEX IF NOT EXISTS idx_bookings_phone_created ON bookings(phone, created_at);
