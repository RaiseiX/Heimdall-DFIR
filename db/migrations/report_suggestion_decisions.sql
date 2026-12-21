SET lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS report_suggestion_decisions (
  id BIGSERIAL PRIMARY KEY,
  case_id UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  suggestion_id CHAR(16) NOT NULL CHECK (suggestion_id ~ '^[0-9a-f]{16}$'),
  type VARCHAR(8) NOT NULL CHECK (type IN ('ajout','retrait')),
  auteur_id UUID NOT NULL REFERENCES users(id),
  decideur_id UUID NOT NULL REFERENCES users(id),
  decision VARCHAR(8) NOT NULL CHECK (decision IN ('acceptee','refusee')),
  extrait VARCHAR(300) NOT NULL,
  section VARCHAR(64) NULL,
  log_seq BIGINT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_rsd_case ON report_suggestion_decisions (case_id, id);

DROP TRIGGER IF EXISTS trg_rsd_append_only ON report_suggestion_decisions;
CREATE TRIGGER trg_rsd_append_only BEFORE UPDATE OR DELETE ON report_suggestion_decisions
  FOR EACH ROW EXECUTE FUNCTION report_history_append_only();
DROP TRIGGER IF EXISTS trg_rsd_no_truncate ON report_suggestion_decisions;
CREATE TRIGGER trg_rsd_no_truncate BEFORE TRUNCATE ON report_suggestion_decisions
  FOR EACH STATEMENT EXECUTE FUNCTION report_history_no_truncate();

ALTER TABLE report_update_log DROP CONSTRAINT IF EXISTS report_update_log_nature_check;
ALTER TABLE report_update_log ADD CONSTRAINT report_update_log_nature_check
  CHECK (nature IN ('ecriture','suppression','collage','mise_en_forme','validation_ia','marque_ia','mixte','remplissage_ia','restauration','relecture','suggestion'));
