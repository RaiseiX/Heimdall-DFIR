SET lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS report_commentaires (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  parent_id UUID NULL REFERENCES report_commentaires(id) ON DELETE CASCADE,
  section VARCHAR(64) NOT NULL,
  ancre_debut BYTEA NULL,
  ancre_fin BYTEA NULL,
  extrait VARCHAR(300) NOT NULL,
  auteur_id UUID NOT NULL REFERENCES users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CHECK ((ancre_debut IS NULL) = (ancre_fin IS NULL)),
  CHECK (parent_id IS NULL OR ancre_debut IS NULL),
  CHECK (parent_id IS NOT NULL OR ancre_debut IS NOT NULL),
  CHECK (parent_id IS NULL OR parent_id <> id)
);

CREATE TABLE IF NOT EXISTS report_commentaire_evenements (
  id BIGSERIAL PRIMARY KEY,
  commentaire_id UUID NOT NULL REFERENCES report_commentaires(id) ON DELETE CASCADE,
  case_id UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  type VARCHAR(16) NOT NULL CHECK (type IN ('corps','resolu','rouvert','supprime')),
  corps VARCHAR(4000) NULL,
  acteur_id UUID NOT NULL REFERENCES users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CHECK ((type = 'corps') = (corps IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS idx_rcm_case ON report_commentaires (case_id, created_at);
CREATE INDEX IF NOT EXISTS idx_rcm_parent ON report_commentaires (parent_id) WHERE parent_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_rcme_commentaire ON report_commentaire_evenements (commentaire_id, id);
CREATE INDEX IF NOT EXISTS idx_rcme_case ON report_commentaire_evenements (case_id);

DROP TRIGGER IF EXISTS trg_rcm_append_only ON report_commentaires;
CREATE TRIGGER trg_rcm_append_only BEFORE UPDATE OR DELETE ON report_commentaires
  FOR EACH ROW EXECUTE FUNCTION report_history_append_only();
DROP TRIGGER IF EXISTS trg_rcm_no_truncate ON report_commentaires;
CREATE TRIGGER trg_rcm_no_truncate BEFORE TRUNCATE ON report_commentaires
  FOR EACH STATEMENT EXECUTE FUNCTION report_history_no_truncate();

DROP TRIGGER IF EXISTS trg_rcme_append_only ON report_commentaire_evenements;
CREATE TRIGGER trg_rcme_append_only BEFORE UPDATE OR DELETE ON report_commentaire_evenements
  FOR EACH ROW EXECUTE FUNCTION report_history_append_only();
DROP TRIGGER IF EXISTS trg_rcme_no_truncate ON report_commentaire_evenements;
CREATE TRIGGER trg_rcme_no_truncate BEFORE TRUNCATE ON report_commentaire_evenements
  FOR EACH STATEMENT EXECUTE FUNCTION report_history_no_truncate();
