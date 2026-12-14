SET lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS report_client_bindings (
  case_id    UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  client_id  BIGINT NOT NULL,
  user_id    UUID NULL REFERENCES users(id),
  origine    VARCHAR(16) NOT NULL CHECK (origine IN ('editeur','ia','restauration','anterieur')),
  modele     VARCHAR(64) NULL,
  version_source UUID NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (case_id, client_id)
);

CREATE TABLE IF NOT EXISTS report_update_log (
  seq BIGSERIAL PRIMARY KEY,
  case_id UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  user_id UUID NULL REFERENCES users(id),
  origine VARCHAR(16) NOT NULL CHECK (origine IN ('editeur','ia','restauration','anterieur')),
  nature VARCHAR(20) NOT NULL CHECK (nature IN ('ecriture','suppression','collage','mise_en_forme','validation_ia','marque_ia','mixte','remplissage_ia','restauration')),
  sections TEXT[] NOT NULL DEFAULT '{}',
  client_ids BIGINT[] NOT NULL,
  car_ajoutes INTEGER NOT NULL DEFAULT 0,
  car_supprimes INTEGER NOT NULL DEFAULT 0,
  nb_updates INTEGER NOT NULL DEFAULT 1,
  debut_at TIMESTAMPTZ NOT NULL,
  fin_at TIMESTAMPTZ NOT NULL,
  update BYTEA NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rul_case_seq  ON report_update_log (case_id, seq);
CREATE INDEX IF NOT EXISTS idx_rul_case_fin  ON report_update_log (case_id, fin_at);
CREATE INDEX IF NOT EXISTS idx_rul_case_user ON report_update_log (case_id, user_id, fin_at);

CREATE TABLE IF NOT EXISTS report_versions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  numero INTEGER NULL,
  nature VARCHAR(20) NOT NULL CHECK (nature IN ('initiale','manuelle','export','avant_restauration','restauration','technique')),
  libelle VARCHAR(120) NULL,
  created_by UUID NULL REFERENCES users(id),
  log_seq BIGINT NULL,
  ydoc BYTEA NOT NULL,
  contenu_canonique TEXT NOT NULL,
  content_hash CHAR(64) NOT NULL,
  hash_algo VARCHAR(16) NOT NULL DEFAULT 'sha256-c1',
  restaure_depuis UUID NULL REFERENCES report_versions(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CHECK ((nature = 'technique') = (numero IS NULL))
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_rv_case_numero ON report_versions (case_id, numero) WHERE numero IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_rv_case_seq ON report_versions (case_id, log_seq);

ALTER TABLE reports ADD COLUMN IF NOT EXISTS report_version_id UUID NULL REFERENCES report_versions(id);
ALTER TABLE reports ADD COLUMN IF NOT EXISTS pdf_sha256 CHAR(64) NULL;

CREATE OR REPLACE FUNCTION report_history_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE'
     AND current_setting('heimdall.purge_dossier', true) = OLD.case_id::text THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'report history is append-only: % on %', TG_OP, TG_TABLE_NAME
    USING ERRCODE = '42501';
END;
$$;

CREATE OR REPLACE FUNCTION report_history_no_truncate() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'report history is append-only: TRUNCATE on %', TG_TABLE_NAME
    USING ERRCODE = '42501';
END;
$$;

DROP TRIGGER IF EXISTS trg_rcb_append_only ON report_client_bindings;
CREATE TRIGGER trg_rcb_append_only BEFORE UPDATE OR DELETE ON report_client_bindings
  FOR EACH ROW EXECUTE FUNCTION report_history_append_only();
DROP TRIGGER IF EXISTS trg_rcb_no_truncate ON report_client_bindings;
CREATE TRIGGER trg_rcb_no_truncate BEFORE TRUNCATE ON report_client_bindings
  FOR EACH STATEMENT EXECUTE FUNCTION report_history_no_truncate();

DROP TRIGGER IF EXISTS trg_rul_append_only ON report_update_log;
CREATE TRIGGER trg_rul_append_only BEFORE UPDATE OR DELETE ON report_update_log
  FOR EACH ROW EXECUTE FUNCTION report_history_append_only();
DROP TRIGGER IF EXISTS trg_rul_no_truncate ON report_update_log;
CREATE TRIGGER trg_rul_no_truncate BEFORE TRUNCATE ON report_update_log
  FOR EACH STATEMENT EXECUTE FUNCTION report_history_no_truncate();

DROP TRIGGER IF EXISTS trg_rv_append_only ON report_versions;
CREATE TRIGGER trg_rv_append_only BEFORE UPDATE OR DELETE ON report_versions
  FOR EACH ROW EXECUTE FUNCTION report_history_append_only();
DROP TRIGGER IF EXISTS trg_rv_no_truncate ON report_versions;
CREATE TRIGGER trg_rv_no_truncate BEFORE TRUNCATE ON report_versions
  FOR EACH STATEMENT EXECUTE FUNCTION report_history_no_truncate();
