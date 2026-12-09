SET lock_timeout = '5s';

ALTER TABLE cases ADD COLUMN IF NOT EXISTS ai_provider_id UUID NULL REFERENCES ai_providers(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_cases_ai_provider_id ON cases(ai_provider_id) WHERE ai_provider_id IS NOT NULL;
