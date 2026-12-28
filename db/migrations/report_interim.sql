SET lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS report_interim_exports (
  case_id UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  number INTEGER NOT NULL CHECK (number >= 1),
  version_id UUID NOT NULL REFERENCES report_versions(id) DEFERRABLE INITIALLY DEFERRED,
  content_hash CHAR(64) NOT NULL CHECK (content_hash ~ '^[0-9a-f]{64}$'),
  created_by UUID NULL REFERENCES users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (case_id, number)
);

DROP TRIGGER IF EXISTS trg_rie_append_only ON report_interim_exports;
CREATE TRIGGER trg_rie_append_only BEFORE UPDATE OR DELETE ON report_interim_exports
  FOR EACH ROW EXECUTE FUNCTION report_history_append_only();
DROP TRIGGER IF EXISTS trg_rie_no_truncate ON report_interim_exports;
CREATE TRIGGER trg_rie_no_truncate BEFORE TRUNCATE ON report_interim_exports
  FOR EACH STATEMENT EXECUTE FUNCTION report_history_no_truncate();

CREATE TABLE IF NOT EXISTS report_interim_announcements (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id UUID NOT NULL,
  number INTEGER NOT NULL,
  audience VARCHAR(16) NOT NULL CHECK (audience IN ('full','executive','technical','legal')),
  ioc_ids UUID[] NOT NULL DEFAULT '{}',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  FOREIGN KEY (case_id, number) REFERENCES report_interim_exports(case_id, number) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_report_interim_announcements_case ON report_interim_announcements(case_id, number);

DROP TRIGGER IF EXISTS trg_ria_append_only ON report_interim_announcements;
CREATE TRIGGER trg_ria_append_only BEFORE UPDATE OR DELETE ON report_interim_announcements
  FOR EACH ROW EXECUTE FUNCTION report_history_append_only();
DROP TRIGGER IF EXISTS trg_ria_no_truncate ON report_interim_announcements;
CREATE TRIGGER trg_ria_no_truncate BEFORE TRUNCATE ON report_interim_announcements
  FOR EACH STATEMENT EXECUTE FUNCTION report_history_no_truncate();

ALTER TABLE reports ADD COLUMN IF NOT EXISTS interim_number INTEGER NULL CHECK (interim_number >= 1);
