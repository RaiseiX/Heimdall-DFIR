SET lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS report_template_drafts (
  template_id INTEGER PRIMARY KEY REFERENCES report_templates(id) ON DELETE CASCADE,
  base_numero INTEGER NOT NULL CHECK (base_numero >= 1),
  ydoc BYTEA NOT NULL CHECK (octet_length(ydoc) <= 2097152),
  registre JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (pg_column_size(registre) <= 262144),
  updated_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
