-- Store partner onboarding knowledge test results and submitted choices.
ALTER TABLE partner_applications ADD COLUMN quiz_score INTEGER NOT NULL DEFAULT 0;
ALTER TABLE partner_applications ADD COLUMN quiz_correct INTEGER NOT NULL DEFAULT 0;
ALTER TABLE partner_applications ADD COLUMN quiz_total INTEGER NOT NULL DEFAULT 10;
ALTER TABLE partner_applications ADD COLUMN quiz_answers_json TEXT;
ALTER TABLE partner_applications ADD COLUMN quiz_submitted_at TEXT;
