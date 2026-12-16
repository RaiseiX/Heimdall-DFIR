SET lock_timeout = '5s';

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
        OR EXISTS (SELECT 1 FROM report_drafts d WHERE d.template_revision_id = r.id))
  ) THEN
    RAISE EXCEPTION 'report template asset % is used by an export or a draft', OLD.sha256
      USING ERRCODE = '42501';
  END IF;
  RETURN OLD;
END;
$$;
