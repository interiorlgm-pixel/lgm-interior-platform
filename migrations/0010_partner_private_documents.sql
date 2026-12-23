-- Private R2 object references for mandatory partner identity and skill documents.
ALTER TABLE partner_applications ADD COLUMN photo_key TEXT;
ALTER TABLE partner_applications ADD COLUMN photo_content_type TEXT;
ALTER TABLE partner_applications ADD COLUMN certificate_key TEXT;
ALTER TABLE partner_applications ADD COLUMN certificate_content_type TEXT;
