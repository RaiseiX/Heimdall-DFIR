SET lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS report_revues (
  case_id UUID PRIMARY KEY REFERENCES cases(id) ON DELETE CASCADE,
  statut VARCHAR(16) NOT NULL DEFAULT 'brouillon' CHECK (statut IN ('brouillon','en_relecture','approuve','livre')),
  demandeur_id UUID NULL REFERENCES users(id),
  relecteur_id UUID NULL REFERENCES users(id),
  version_approuvee_id UUID NULL REFERENCES report_versions(id) DEFERRABLE INITIALLY DEFERRED,
  empreinte_approuvee CHAR(64) NULL CHECK (empreinte_approuvee ~ '^[0-9a-f]{64}$'),
  template_revision_approuvee UUID NULL REFERENCES report_template_revisions(id),
  revision INTEGER NOT NULL DEFAULT 0,
  updated_by UUID NULL REFERENCES users(id),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CHECK (relecteur_id IS NULL OR relecteur_id <> demandeur_id)
);

CREATE TABLE IF NOT EXISTS report_revue_transitions (
  id BIGSERIAL PRIMARY KEY,
  case_id UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  de VARCHAR(16) NOT NULL CHECK (de IN ('brouillon','en_relecture','approuve','livre')),
  vers VARCHAR(16) NOT NULL CHECK (vers IN ('brouillon','en_relecture','approuve','livre')),
  acteur_id UUID NULL REFERENCES users(id),
  motif VARCHAR(300) NULL,
  version_id UUID NULL REFERENCES report_versions(id) DEFERRABLE INITIALLY DEFERRED,
  content_hash CHAR(64) NULL CHECK (content_hash ~ '^[0-9a-f]{64}$'),
  template_revision_id UUID NULL REFERENCES report_template_revisions(id),
  relecteur_id UUID NULL REFERENCES users(id),
  details JSONB NOT NULL DEFAULT '{}',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_rrt_case ON report_revue_transitions (case_id, id);

DROP TRIGGER IF EXISTS trg_rrt_append_only ON report_revue_transitions;
CREATE TRIGGER trg_rrt_append_only BEFORE UPDATE OR DELETE ON report_revue_transitions
  FOR EACH ROW EXECUTE FUNCTION report_history_append_only();
DROP TRIGGER IF EXISTS trg_rrt_no_truncate ON report_revue_transitions;
CREATE TRIGGER trg_rrt_no_truncate BEFORE TRUNCATE ON report_revue_transitions
  FOR EACH STATEMENT EXECUTE FUNCTION report_history_no_truncate();

ALTER TABLE report_versions DROP CONSTRAINT IF EXISTS report_versions_nature_check;
ALTER TABLE report_versions ADD CONSTRAINT report_versions_nature_check
  CHECK (nature IN ('initiale','manuelle','export','avant_restauration','restauration','technique','approbation'));
