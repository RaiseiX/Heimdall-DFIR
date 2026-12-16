SET lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS report_history_usage (
  case_id UUID PRIMARY KEY REFERENCES cases(id) ON DELETE CASCADE,
  bytes BIGINT NOT NULL DEFAULT 0
);

INSERT INTO report_history_usage (case_id, bytes)
SELECT case_id, SUM(taille)::bigint FROM (
  SELECT case_id, octet_length(update)::bigint AS taille FROM report_update_log
  UNION ALL
  SELECT case_id, (octet_length(ydoc) + octet_length(contenu_canonique))::bigint FROM report_versions
) t
GROUP BY case_id
ON CONFLICT (case_id) DO NOTHING;

CREATE OR REPLACE FUNCTION report_history_usage_add() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  taille BIGINT;
BEGIN
  IF TG_TABLE_NAME = 'report_update_log' THEN
    taille := octet_length(NEW.update);
  ELSE
    taille := octet_length(NEW.ydoc) + octet_length(NEW.contenu_canonique);
  END IF;
  INSERT INTO report_history_usage (case_id, bytes) VALUES (NEW.case_id, taille)
  ON CONFLICT (case_id) DO UPDATE SET bytes = report_history_usage.bytes + EXCLUDED.bytes;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_rul_usage ON report_update_log;
CREATE TRIGGER trg_rul_usage AFTER INSERT ON report_update_log
  FOR EACH ROW EXECUTE FUNCTION report_history_usage_add();
DROP TRIGGER IF EXISTS trg_rv_usage ON report_versions;
CREATE TRIGGER trg_rv_usage AFTER INSERT ON report_versions
  FOR EACH ROW EXECUTE FUNCTION report_history_usage_add();

CREATE OR REPLACE FUNCTION report_history_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE'
     AND lower(current_setting('heimdall.purge_dossier', true)) = lower(OLD.case_id::text) THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'report history is append-only: % on %', TG_OP, TG_TABLE_NAME
    USING ERRCODE = '42501';
END;
$$;
