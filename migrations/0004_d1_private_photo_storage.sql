-- Limited pilot alternative to R2: store small, compressed work photos in private D1.
-- D1 Free has a 500 MB per-database limit and a 2 MB maximum BLOB/row size.
-- Keep each uploaded image at or below 1.5 MB; authenticated upload/download APIs are required
-- before this column is used. Never expose photo_data through public booking endpoints.
ALTER TABLE work_photos ADD COLUMN photo_data BLOB
  CHECK(photo_data IS NULL OR length(photo_data) <= 1500000);
ALTER TABLE work_photos ADD COLUMN photo_size_bytes INTEGER
  CHECK(photo_size_bytes IS NULL OR (photo_size_bytes >= 0 AND photo_size_bytes <= 1500000));
