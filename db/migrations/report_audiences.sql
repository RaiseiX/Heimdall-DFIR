SET lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS case_report_template_audiences (
  case_id UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  audience VARCHAR(16) NOT NULL CHECK (audience IN ('executive','technical','legal')),
  template_id INTEGER NOT NULL REFERENCES report_templates(id),
  updated_by UUID NULL REFERENCES users(id),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (case_id, audience)
);

CREATE TABLE IF NOT EXISTS report_approval_templates (
  version_id UUID NOT NULL REFERENCES report_versions(id) DEFERRABLE INITIALLY DEFERRED,
  case_id UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  audience VARCHAR(16) NOT NULL CHECK (audience IN ('full','executive','technical','legal')),
  template_revision_id UUID NOT NULL REFERENCES report_template_revisions(id),
  PRIMARY KEY (version_id, audience)
);

CREATE INDEX IF NOT EXISTS idx_rat_case ON report_approval_templates (case_id);
CREATE INDEX IF NOT EXISTS idx_rat_template_revision ON report_approval_templates (template_revision_id);

DROP TRIGGER IF EXISTS trg_rat_append_only ON report_approval_templates;
CREATE TRIGGER trg_rat_append_only BEFORE UPDATE OR DELETE ON report_approval_templates
  FOR EACH ROW EXECUTE FUNCTION report_history_append_only();
DROP TRIGGER IF EXISTS trg_rat_no_truncate ON report_approval_templates;
CREATE TRIGGER trg_rat_no_truncate BEFORE TRUNCATE ON report_approval_templates
  FOR EACH STATEMENT EXECUTE FUNCTION report_history_no_truncate();

ALTER TABLE reports ADD COLUMN IF NOT EXISTS audience VARCHAR(16) NULL CHECK (audience IN ('full','executive','technical','legal'));
ALTER TABLE reports ADD COLUMN IF NOT EXISTS tlp VARCHAR(16) NULL CHECK (tlp IN ('clear','green','amber','amber_strict','red'));
ALTER TABLE reports ADD COLUMN IF NOT EXISTS template_revision_id UUID NULL REFERENCES report_template_revisions(id);
ALTER TABLE reports ADD COLUMN IF NOT EXISTS filtered_content_sha256 CHAR(64) NULL CHECK (filtered_content_sha256 ~ '^[0-9a-f]{64}$');

CREATE OR REPLACE FUNCTION report_template_asset_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP <> 'DELETE' OR COALESCE(current_setting('heimdall.purge_logos', true), '') <> 'on' THEN
    RAISE EXCEPTION 'report template assets are append-only: % on %', TG_OP, TG_TABLE_NAME
      USING ERRCODE = '42501';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM report_templates t WHERE t.id = OLD.template_id AND t.archive_le IS NOT NULL AND t.origine <> 'integre') THEN
    RAISE EXCEPTION 'report template assets can only be purged from an archived template'
      USING ERRCODE = '42501';
  END IF;
  IF EXISTS (
    SELECT 1 FROM report_template_revisions r
    WHERE r.template_id = OLD.template_id
      AND jsonb_path_exists(r.contenu, '$.identite.pages.**.asset ? (@ == $sha)', jsonb_build_object('sha', OLD.sha256::text))
      AND (EXISTS (SELECT 1 FROM report_versions v WHERE v.template_revision_id = r.id)
        OR EXISTS (SELECT 1 FROM report_drafts d WHERE d.template_revision_id = r.id)
        OR EXISTS (SELECT 1 FROM report_approval_templates m WHERE m.template_revision_id = r.id)
        OR EXISTS (SELECT 1 FROM reports p WHERE p.template_revision_id = r.id))
  ) THEN
    RAISE EXCEPTION 'report template asset % is used by an export, an approval or a draft', OLD.sha256
      USING ERRCODE = '42501';
  END IF;
  RETURN OLD;
END;
$$;
