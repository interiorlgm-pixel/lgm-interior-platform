ALTER TABLE partners ADD COLUMN discount_authorized INTEGER NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_partners_discount_authorized ON partners(discount_authorized,status);
