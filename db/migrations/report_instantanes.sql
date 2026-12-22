SET lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS report_instantanes (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  type TEXT NOT NULL CHECK (type IN ('matrice_risque','attack','chronologie','graphique')),
  contenu JSONB NOT NULL,
  empreinte CHAR(64) NOT NULL CHECK (empreinte ~ '^[0-9a-f]{64}$'),
  octets INTEGER NOT NULL CHECK (octets BETWEEN 1 AND 65536),
  CHECK (octet_length(contenu::text) = octets),
  cree_par UUID NULL REFERENCES users(id),
  cree_le TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (case_id, empreinte)
);

CREATE INDEX IF NOT EXISTS idx_rinst_case_cree_le ON report_instantanes (case_id, cree_le DESC);

DROP TRIGGER IF EXISTS trg_rinst_append_only ON report_instantanes;
CREATE TRIGGER trg_rinst_append_only BEFORE UPDATE OR DELETE ON report_instantanes
  FOR EACH ROW EXECUTE FUNCTION report_history_append_only();
DROP TRIGGER IF EXISTS trg_rinst_no_truncate ON report_instantanes;
CREATE TRIGGER trg_rinst_no_truncate BEFORE TRUNCATE ON report_instantanes
  FOR EACH STATEMENT EXECUTE FUNCTION report_history_no_truncate();
