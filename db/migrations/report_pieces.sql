SET lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS report_pieces (
  case_id UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  evidence_id UUID NOT NULL,
  numero INTEGER NOT NULL CHECK (numero BETWEEN 1 AND 100000),
  attribue_le TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (case_id, evidence_id),
  UNIQUE (case_id, numero)
);

DROP TRIGGER IF EXISTS trg_rp_append_only ON report_pieces;
CREATE TRIGGER trg_rp_append_only BEFORE UPDATE OR DELETE ON report_pieces
  FOR EACH ROW EXECUTE FUNCTION report_history_append_only();
DROP TRIGGER IF EXISTS trg_rp_no_truncate ON report_pieces;
CREATE TRIGGER trg_rp_no_truncate BEFORE TRUNCATE ON report_pieces
  FOR EACH STATEMENT EXECUTE FUNCTION report_history_no_truncate();
