-- Store small, private partner application documents in D1 instead of an R2 bucket.
-- Upload limits are intentionally capped to keep each row below D1's row-size ceiling.
ALTER TABLE partner_applications ADD COLUMN photo_data BLOB;
ALTER TABLE partner_applications ADD COLUMN certificate_data BLOB;
