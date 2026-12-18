SET lock_timeout = '5s';

CREATE OR REPLACE FUNCTION report_history_usage_add() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  taille BIGINT;
BEGIN
  IF TG_TABLE_NAME = 'report_update_log' THEN
    taille := octet_length(NEW.update) + 200;
  ELSIF TG_TABLE_NAME = 'report_versions' THEN
    taille := octet_length(NEW.ydoc) + octet_length(NEW.contenu_canonique) + 300;
  ELSE
    taille := 150;
  END IF;
  INSERT INTO report_history_usage (case_id, bytes) VALUES (NEW.case_id, taille)
  ON CONFLICT (case_id) DO UPDATE SET bytes = report_history_usage.bytes + EXCLUDED.bytes;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_rcb_usage ON report_client_bindings;
CREATE TRIGGER trg_rcb_usage AFTER INSERT ON report_client_bindings
  FOR EACH ROW EXECUTE FUNCTION report_history_usage_add();

INSERT INTO report_history_usage (case_id, bytes)
SELECT case_id, SUM(taille)::bigint FROM (
  SELECT case_id, octet_length(update)::bigint + 200 AS taille FROM report_update_log
  UNION ALL
  SELECT case_id, (octet_length(ydoc) + octet_length(contenu_canonique))::bigint + 300 FROM report_versions
  UNION ALL
  SELECT case_id, 150::bigint FROM report_client_bindings
) t
GROUP BY case_id
ON CONFLICT (case_id) DO UPDATE SET bytes = EXCLUDED.bytes;

CREATE INDEX IF NOT EXISTS idx_rv_user_export_restauration
  ON report_versions (created_by, created_at)
  WHERE nature IN ('export', 'restauration');
