SET lock_timeout = '5s';

ALTER TABLE case_notifications ADD COLUMN IF NOT EXISTS title VARCHAR(160);
ALTER TABLE case_notifications ADD COLUMN IF NOT EXISTS body VARCHAR(1000);
ALTER TABLE case_notifications ADD COLUMN IF NOT EXISTS link VARCHAR(300);
ALTER TABLE case_notifications ADD COLUMN IF NOT EXISTS severity VARCHAR(10) NOT NULL DEFAULT 'info';
ALTER TABLE case_notifications ADD COLUMN IF NOT EXISTS read_at TIMESTAMPTZ;
ALTER TABLE case_notifications ADD COLUMN IF NOT EXISTS archived_at TIMESTAMPTZ;
ALTER TABLE case_notifications ADD COLUMN IF NOT EXISTS dedupe_key VARCHAR(120);
ALTER TABLE case_notifications ADD COLUMN IF NOT EXISTS actor_id UUID REFERENCES users(id) ON DELETE SET NULL;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'case_notifications_severity_check') THEN
    ALTER TABLE case_notifications
      ADD CONSTRAINT case_notifications_severity_check CHECK (severity IN ('info', 'warning', 'critical'));
  END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_notif_inbox_list
  ON case_notifications (user_id, archived_at, read, created_at DESC, id DESC);

CREATE UNIQUE INDEX IF NOT EXISTS idx_notif_dedupe
  ON case_notifications (user_id, dedupe_key)
  WHERE dedupe_key IS NOT NULL AND read = FALSE AND archived_at IS NULL;
