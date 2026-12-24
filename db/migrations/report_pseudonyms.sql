SET lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS report_pseudonyms (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  position INTEGER NOT NULL CHECK (position >= 0),
  created_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (case_id, position),
  UNIQUE (id, case_id)
);

CREATE TABLE IF NOT EXISTS report_pseudonym_terms (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  pseudonym_id UUID NOT NULL,
  case_id UUID NOT NULL,
  kind VARCHAR(16) NOT NULL CHECK (kind IN ('name','account','email','sid','other')),
  term TEXT NOT NULL CHECK (char_length(term) BETWEEN 1 AND 200),
  normalized TEXT NOT NULL CHECK (char_length(normalized) BETWEEN 2 AND 1000),
  created_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
  removed_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
  removed_at TIMESTAMPTZ NULL,
  FOREIGN KEY (pseudonym_id, case_id) REFERENCES report_pseudonyms (id, case_id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_rpt_active_term ON report_pseudonym_terms (case_id, normalized) WHERE removed_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_rpt_pseudonym ON report_pseudonym_terms (pseudonym_id);

CREATE TABLE IF NOT EXISTS report_pseudonym_dismissals (
  case_id UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  normalized TEXT NOT NULL CHECK (char_length(normalized) BETWEEN 1 AND 1000),
  dismissed_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
  dismissed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (case_id, normalized)
);

ALTER TABLE reports ADD COLUMN IF NOT EXISTS pseudonymized BOOLEAN NULL;
ALTER TABLE reports ADD COLUMN IF NOT EXISTS pseudonym_digest CHAR(64) NULL CHECK (pseudonym_digest ~ '^[0-9a-f]{64}$');
