PRAGMA foreign_keys=ON;
-- Only the assigned partner may insert location updates through the authenticated API.
CREATE TABLE IF NOT EXISTS partner_location_updates (
  id TEXT PRIMARY KEY,
  booking_id TEXT NOT NULL,
  partner_id TEXT NOT NULL,
  latitude REAL NOT NULL CHECK(latitude BETWEEN -90 AND 90),
  longitude REAL NOT NULL CHECK(longitude BETWEEN -180 AND 180),
  accuracy_m REAL NOT NULL DEFAULT 0 CHECK(accuracy_m >= 0),
  recorded_at TEXT NOT NULL,
  FOREIGN KEY(booking_id) REFERENCES bookings(id) ON DELETE CASCADE,
  FOREIGN KEY(partner_id) REFERENCES partners(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_partner_location_latest
  ON partner_location_updates(booking_id, partner_id, recorded_at DESC);
