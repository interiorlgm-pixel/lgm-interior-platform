PRAGMA foreign_keys=ON;

-- Versioned quotation line items; visibility is enforced by authenticated API routes.
CREATE TABLE IF NOT EXISTS quotation_items (
  id TEXT PRIMARY KEY,
  quotation_id TEXT NOT NULL,
  description TEXT NOT NULL,
  quantity REAL NOT NULL DEFAULT 1 CHECK(quantity > 0),
  unit TEXT NOT NULL DEFAULT 'item',
  unit_rate_paise INTEGER NOT NULL DEFAULT 0 CHECK(unit_rate_paise >= 0),
  amount_paise INTEGER NOT NULL DEFAULT 0 CHECK(amount_paise >= 0),
  sort_order INTEGER NOT NULL DEFAULT 0,
  FOREIGN KEY(quotation_id) REFERENCES quotations(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_quotation_items_quote ON quotation_items(quotation_id, sort_order);

-- Interview records are separate from applications so an application can have a history.
CREATE TABLE IF NOT EXISTS partner_interviews (
  id TEXT PRIMARY KEY,
  application_id TEXT NOT NULL,
  scheduled_at TEXT,
  interview_status TEXT NOT NULL DEFAULT 'PENDING'
    CHECK(interview_status IN ('PENDING','SCHEDULED','PASSED','FAILED','RESCHEDULED')),
  notes TEXT,
  reviewed_by TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT,
  FOREIGN KEY(application_id) REFERENCES partner_applications(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_partner_interviews_app ON partner_interviews(application_id, created_at);

-- Auditable booking status timeline.
CREATE TABLE IF NOT EXISTS booking_status_history (
  id TEXT PRIMARY KEY,
  booking_id TEXT NOT NULL,
  old_status TEXT,
  new_status TEXT NOT NULL,
  changed_by_role TEXT NOT NULL,
  changed_by_id TEXT,
  note TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY(booking_id) REFERENCES bookings(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_booking_history_booking ON booking_status_history(booking_id, created_at);

-- Partner/customer messages for a job. API must authorize participants before read/write.
CREATE TABLE IF NOT EXISTS booking_messages (
  id TEXT PRIMARY KEY,
  booking_id TEXT NOT NULL,
  sender_role TEXT NOT NULL CHECK(sender_role IN ('CUSTOMER','PARTNER','ADMIN')),
  sender_id TEXT,
  message TEXT NOT NULL,
  created_at TEXT NOT NULL,
  FOREIGN KEY(booking_id) REFERENCES bookings(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_booking_messages_booking ON booking_messages(booking_id, created_at);

-- Location pings for live job tracking. API must restrict access to assigned job participants.
CREATE TABLE IF NOT EXISTS partner_location_updates (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  booking_id TEXT NOT NULL,
  partner_id TEXT NOT NULL,
  latitude REAL NOT NULL CHECK(latitude BETWEEN -90 AND 90),
  longitude REAL NOT NULL CHECK(longitude BETWEEN -180 AND 180),
  accuracy_m REAL,
  recorded_at TEXT NOT NULL,
  FOREIGN KEY(booking_id) REFERENCES bookings(id) ON DELETE CASCADE,
  FOREIGN KEY(partner_id) REFERENCES partners(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_partner_location_booking ON partner_location_updates(booking_id, recorded_at DESC);

-- Payment webhook/idempotency ledger. Never trust client-supplied paid status.
CREATE TABLE IF NOT EXISTS payment_webhook_events (
  provider_event_id TEXT PRIMARY KEY,
  provider TEXT NOT NULL,
  event_type TEXT NOT NULL,
  processed_at TEXT,
  processing_status TEXT NOT NULL DEFAULT 'RECEIVED'
    CHECK(processing_status IN ('RECEIVED','PROCESSED','FAILED')),
  created_at TEXT NOT NULL
);

-- Durable notification queue; delivery provider integration is a separate deployment step.
CREATE TABLE IF NOT EXISTS notification_outbox (
  id TEXT PRIMARY KEY,
  recipient TEXT NOT NULL,
  channel TEXT NOT NULL CHECK(channel IN ('SMS','EMAIL','WHATSAPP','IN_APP')),
  template_key TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'PENDING'
    CHECK(status IN ('PENDING','SENT','FAILED')),
  attempts INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  sent_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_notification_outbox_status ON notification_outbox(status, created_at);
