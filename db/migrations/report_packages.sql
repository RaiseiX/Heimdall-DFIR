SET lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS report_signing_keys (
  fingerprint CHAR(64) PRIMARY KEY CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
  public_key_pem TEXT NOT NULL,
  first_used_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE OR REPLACE FUNCTION report_signing_keys_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'report signing keys are append-only: %', TG_OP USING ERRCODE = '42501';
END;
$$;
DROP TRIGGER IF EXISTS trg_rsk_append_only ON report_signing_keys;
CREATE TRIGGER trg_rsk_append_only BEFORE UPDATE OR DELETE ON report_signing_keys
  FOR EACH ROW EXECUTE FUNCTION report_signing_keys_guard();
DROP TRIGGER IF EXISTS trg_rsk_no_truncate ON report_signing_keys;
CREATE TRIGGER trg_rsk_no_truncate BEFORE TRUNCATE ON report_signing_keys
  FOR EACH STATEMENT EXECUTE FUNCTION report_signing_keys_guard();

-- Everything in the archive except the PDF, so that a later download gives the same bytes.
CREATE TABLE IF NOT EXISTS report_packages (
  report_id UUID PRIMARY KEY REFERENCES reports(id) ON DELETE CASCADE,
  case_id UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  files JSONB NOT NULL,
  zip_sha256 CHAR(64) NOT NULL CHECK (zip_sha256 ~ '^[0-9a-f]{64}$'),
  key_fingerprint CHAR(64) NOT NULL REFERENCES report_signing_keys(fingerprint),
  created_by UUID NULL REFERENCES users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_report_packages_case ON report_packages(case_id);
CREATE INDEX IF NOT EXISTS idx_report_packages_creator ON report_packages(created_by, created_at);

DROP TRIGGER IF EXISTS trg_rpk_append_only ON report_packages;
CREATE TRIGGER trg_rpk_append_only BEFORE UPDATE OR DELETE ON report_packages
  FOR EACH ROW EXECUTE FUNCTION report_history_append_only();
DROP TRIGGER IF EXISTS trg_rpk_no_truncate ON report_packages;
CREATE TRIGGER trg_rpk_no_truncate BEFORE TRUNCATE ON report_packages
  FOR EACH STATEMENT EXECUTE FUNCTION report_history_no_truncate();
