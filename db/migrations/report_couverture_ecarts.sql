SET lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS report_couverture_ecarts (
  id BIGSERIAL PRIMARY KEY,
  case_id UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  element_type TEXT NOT NULL CHECK (element_type IN ('evenement', 'ioc', 'preuve')),
  element_id TEXT NOT NULL CHECK (char_length(element_id) BETWEEN 1 AND 64),
  raison TEXT NOT NULL CHECK (char_length(raison) BETWEEN 3 AND 300),
  valeurs_sha256 CHAR(64) NOT NULL CHECK (valeurs_sha256 ~ '^[0-9a-f]{64}$'),
  cree_par UUID NULL REFERENCES users(id),
  cree_le TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  retire_par UUID NULL REFERENCES users(id),
  retire_le TIMESTAMPTZ NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_report_couverture_ecarts_actif
  ON report_couverture_ecarts (case_id, element_type, element_id) WHERE retire_le IS NULL;
