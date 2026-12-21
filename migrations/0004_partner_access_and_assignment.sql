ALTER TABLE partner_applications ADD COLUMN email TEXT;
ALTER TABLE partners ADD COLUMN email TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_partners_email ON partners(email) WHERE email IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_partner_applications_email ON partner_applications(email);
