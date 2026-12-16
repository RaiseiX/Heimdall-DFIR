SET lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS ai_providers (
  id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  kind VARCHAR(20) NOT NULL CHECK (kind IN ('ollama', 'openai-compat', 'anthropic', 'gemini')),
  name VARCHAR(80) NOT NULL UNIQUE,
  base_url TEXT NOT NULL,
  default_model VARCHAR(120),
  enabled BOOLEAN NOT NULL DEFAULT FALSE,
  secret_enc TEXT NULL,
  created_by UUID REFERENCES users(id),
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW()
);

ALTER TABLE cases ADD COLUMN IF NOT EXISTS ai_external_allowed BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE cases ADD COLUMN IF NOT EXISTS ai_confidential BOOLEAN NOT NULL DEFAULT TRUE;
