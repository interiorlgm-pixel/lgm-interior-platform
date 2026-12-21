-- Consent-based live location and WebRTC call session records.
-- Access must be mediated by authenticated customer/partner sessions and active booking checks.
CREATE TABLE IF NOT EXISTS location_shares (
 id TEXT PRIMARY KEY,
 booking_id TEXT NOT NULL,
 partner_id TEXT NOT NULL,
 customer_id TEXT,
 status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK(status IN ('ACTIVE','STOPPED','EXPIRED')),
 consented_at TEXT NOT NULL,
 stopped_at TEXT,
 expires_at TEXT NOT NULL,
 created_at TEXT NOT NULL,
 FOREIGN KEY(booking_id) REFERENCES bookings(id),
 FOREIGN KEY(partner_id) REFERENCES partners(id)
);
CREATE INDEX IF NOT EXISTS idx_location_shares_booking_status ON location_shares(booking_id,status);
CREATE TABLE IF NOT EXISTS location_updates (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 share_id TEXT NOT NULL,
 latitude REAL NOT NULL CHECK(latitude BETWEEN -90 AND 90),
 longitude REAL NOT NULL CHECK(longitude BETWEEN -180 AND 180),
 accuracy_m REAL,
 recorded_at TEXT NOT NULL,
 FOREIGN KEY(share_id) REFERENCES location_shares(id)
);
CREATE INDEX IF NOT EXISTS idx_location_updates_share_time ON location_updates(share_id,recorded_at);
CREATE TABLE IF NOT EXISTS call_sessions (
 id TEXT PRIMARY KEY,
 booking_id TEXT NOT NULL,
 customer_id TEXT,
 partner_id TEXT NOT NULL,
 provider TEXT NOT NULL DEFAULT 'WEBRTC',
 status TEXT NOT NULL DEFAULT 'RINGING' CHECK(status IN ('RINGING','CONNECTED','ENDED','MISSED','REJECTED')),
 started_at TEXT NOT NULL,
 connected_at TEXT,
 ended_at TEXT,
 created_at TEXT NOT NULL,
 FOREIGN KEY(booking_id) REFERENCES bookings(id),
 FOREIGN KEY(partner_id) REFERENCES partners(id)
);
CREATE INDEX IF NOT EXISTS idx_call_sessions_booking_created ON call_sessions(booking_id,created_at);

-- Photo metadata only; image bytes belong in private object storage (R2), never public URLs.
CREATE TABLE IF NOT EXISTS work_photos (
 id TEXT PRIMARY KEY,
 booking_id TEXT NOT NULL,
 partner_id TEXT NOT NULL,
 photo_stage TEXT NOT NULL CHECK(photo_stage IN ('BEFORE','PROGRESS','AFTER')),
 object_key TEXT NOT NULL,
 mime_type TEXT NOT NULL,
 uploaded_at TEXT NOT NULL,
 FOREIGN KEY(booking_id) REFERENCES bookings(id),
 FOREIGN KEY(partner_id) REFERENCES partners(id)
);
CREATE INDEX IF NOT EXISTS idx_work_photos_booking_stage ON work_photos(booking_id,photo_stage);
