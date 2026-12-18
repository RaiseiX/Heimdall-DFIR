SET lock_timeout = '5s';
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE TABLE IF NOT EXISTS case_mention_paths (
  case_id UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  path TEXT NOT NULL CHECK (octet_length(path) BETWEEN 1 AND 2000),
  path_lower TEXT GENERATED ALWAYS AS (lower(path)) STORED,
  evidence_id UUID,
  PRIMARY KEY (case_id, path)
);
CREATE INDEX IF NOT EXISTS idx_cmp_path_trgm ON case_mention_paths USING gin (path_lower gin_trgm_ops);
CREATE TABLE IF NOT EXISTS case_mention_index_state (
  case_id UUID PRIMARY KEY REFERENCES cases(id) ON DELETE CASCADE,
  signature TEXT NOT NULL,
  statut TEXT NOT NULL CHECK (statut IN ('construction','pret','erreur')),
  nb_chemins INTEGER NOT NULL DEFAULT 0,
  tronque BOOLEAN NOT NULL DEFAULT FALSE,
  construit_le TIMESTAMPTZ,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
