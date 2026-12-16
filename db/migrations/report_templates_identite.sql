SET lock_timeout = '5s';

ALTER TABLE report_versions ADD COLUMN IF NOT EXISTS diffusion VARCHAR(10) NULL CHECK (diffusion IN ('brouillon','finale'));
ALTER TABLE report_templates ADD COLUMN IF NOT EXISTS duplique_de UUID NULL REFERENCES report_template_revisions(id);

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
      AND jsonb_path_exists(r.contenu, '$.identite.pages.*.logos[*].asset ? (@ == $sha)', jsonb_build_object('sha', OLD.sha256::text))
      AND (EXISTS (SELECT 1 FROM report_versions v WHERE v.template_revision_id = r.id)
        OR EXISTS (SELECT 1 FROM report_drafts d WHERE d.template_revision_id = r.id))
  ) THEN
    RAISE EXCEPTION 'report template asset % is used by an export or a draft', OLD.sha256
      USING ERRCODE = '42501';
  END IF;
  RETURN OLD;
END;
$$;

DROP TRIGGER IF EXISTS trg_rta_append_only ON report_template_assets;
CREATE TRIGGER trg_rta_append_only BEFORE UPDATE OR DELETE ON report_template_assets
  FOR EACH ROW EXECUTE FUNCTION report_template_asset_guard();
