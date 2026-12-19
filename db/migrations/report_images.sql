SET lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS report_images (
  case_id UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  sha256 CHAR(64) NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
  mime TEXT NOT NULL CHECK (mime IN ('image/png','image/jpeg')),
  origine TEXT NOT NULL CHECK (origine IN ('png','jpeg','svg')),
  taille INTEGER NOT NULL CHECK (taille > 0 AND taille <= 5242880),
  largeur INTEGER NOT NULL CHECK (largeur BETWEEN 1 AND 8192),
  hauteur INTEGER NOT NULL CHECK (hauteur BETWEEN 1 AND 8192),
  octets BYTEA NOT NULL,
  cree_par UUID NULL REFERENCES users(id),
  cree_le TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (case_id, sha256),
  CHECK (sha256 = encode(sha256(octets), 'hex')),
  CHECK (taille = octet_length(octets))
);

CREATE INDEX IF NOT EXISTS idx_ri_case_taille ON report_images (case_id) INCLUDE (taille);

DROP TRIGGER IF EXISTS trg_ri_append_only ON report_images;
CREATE TRIGGER trg_ri_append_only BEFORE UPDATE OR DELETE ON report_images
  FOR EACH ROW EXECUTE FUNCTION report_history_append_only();
DROP TRIGGER IF EXISTS trg_ri_no_truncate ON report_images;
CREATE TRIGGER trg_ri_no_truncate BEFORE TRUNCATE ON report_images
  FOR EACH STATEMENT EXECUTE FUNCTION report_history_no_truncate();
