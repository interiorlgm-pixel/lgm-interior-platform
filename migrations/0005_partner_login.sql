-- Partner passwords are salted PBKDF2 hashes; plaintext passwords are never stored.
ALTER TABLE partners ADD COLUMN password_hash TEXT;
ALTER TABLE partners ADD COLUMN password_salt TEXT;
