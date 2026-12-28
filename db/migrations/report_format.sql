SET lock_timeout = '5s';

ALTER TABLE reports ADD COLUMN IF NOT EXISTS format VARCHAR(4) NOT NULL DEFAULT 'pdf' CHECK (format IN ('pdf', 'docx'));
