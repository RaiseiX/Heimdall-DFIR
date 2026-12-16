SET lock_timeout = '5s';

ALTER TABLE report_templates ADD COLUMN IF NOT EXISTS origine TEXT NOT NULL DEFAULT 'cree' CHECK (origine IN ('integre','cree','importe'));
ALTER TABLE report_templates ADD COLUMN IF NOT EXISTS archive_le TIMESTAMPTZ NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uq_rt_integre ON report_templates ((true)) WHERE origine = 'integre';

CREATE TABLE IF NOT EXISTS report_template_revisions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  template_id INTEGER NOT NULL REFERENCES report_templates(id),
  numero INTEGER NOT NULL CHECK (numero >= 1),
  contenu JSONB NOT NULL,
  empreinte CHAR(64) NOT NULL CHECK (empreinte ~ '^[0-9a-f]{64}$'),
  cree_par UUID NULL REFERENCES users(id),
  cree_le TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (template_id, numero)
);

CREATE TABLE IF NOT EXISTS report_template_assets (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  template_id INTEGER NOT NULL REFERENCES report_templates(id),
  sha256 CHAR(64) NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
  mime TEXT NOT NULL CHECK (mime IN ('image/png','image/jpeg','image/svg+xml')),
  taille INTEGER NOT NULL CHECK (taille > 0 AND taille <= 2097152),
  octets BYTEA NOT NULL CHECK (octet_length(octets) = taille),
  CHECK (sha256 = encode(sha256(octets), 'hex')),
  cree_par UUID NULL REFERENCES users(id),
  cree_le TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (template_id, sha256)
);

ALTER TABLE cases ADD COLUMN IF NOT EXISTS report_template_id INTEGER NULL REFERENCES report_templates(id);
ALTER TABLE report_drafts ADD COLUMN IF NOT EXISTS template_revision_id UUID NULL REFERENCES report_template_revisions(id);
ALTER TABLE report_versions ADD COLUMN IF NOT EXISTS template_revision_id UUID NULL REFERENCES report_template_revisions(id);

CREATE INDEX IF NOT EXISTS idx_cases_report_template ON cases (report_template_id) WHERE report_template_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_rd_template_revision ON report_drafts (template_revision_id) WHERE template_revision_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_rv_template_revision ON report_versions (template_revision_id) WHERE template_revision_id IS NOT NULL;

CREATE OR REPLACE FUNCTION report_template_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'report template history is append-only: % on %', TG_OP, TG_TABLE_NAME
    USING ERRCODE = '42501';
END;
$$;

CREATE OR REPLACE FUNCTION report_template_no_truncate() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'report template history is append-only: TRUNCATE on %', TG_TABLE_NAME
    USING ERRCODE = '42501';
END;
$$;

CREATE OR REPLACE FUNCTION report_template_builtin_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.origine = 'integre' THEN
    RAISE EXCEPTION 'built-in report template is immutable: % on %', TG_OP, TG_TABLE_NAME
      USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'DELETE' THEN
    RETURN OLD;
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION report_template_builtin_insert_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM report_templates WHERE id = NEW.template_id AND origine = 'integre')
     AND EXISTS (SELECT 1 FROM report_template_revisions WHERE template_id = NEW.template_id) THEN
    RAISE EXCEPTION 'built-in report template is immutable: % on %', TG_OP, TG_TABLE_NAME
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_rtr_builtin_insert ON report_template_revisions;
CREATE TRIGGER trg_rtr_builtin_insert BEFORE INSERT ON report_template_revisions
  FOR EACH ROW EXECUTE FUNCTION report_template_builtin_insert_guard();
DROP TRIGGER IF EXISTS trg_rta_builtin_insert ON report_template_assets;
CREATE TRIGGER trg_rta_builtin_insert BEFORE INSERT ON report_template_assets
  FOR EACH ROW EXECUTE FUNCTION report_template_builtin_insert_guard();

DROP TRIGGER IF EXISTS trg_rtr_append_only ON report_template_revisions;
CREATE TRIGGER trg_rtr_append_only BEFORE UPDATE OR DELETE ON report_template_revisions
  FOR EACH ROW EXECUTE FUNCTION report_template_append_only();
DROP TRIGGER IF EXISTS trg_rtr_no_truncate ON report_template_revisions;
CREATE TRIGGER trg_rtr_no_truncate BEFORE TRUNCATE ON report_template_revisions
  FOR EACH STATEMENT EXECUTE FUNCTION report_template_no_truncate();

DROP TRIGGER IF EXISTS trg_rta_append_only ON report_template_assets;
CREATE TRIGGER trg_rta_append_only BEFORE UPDATE OR DELETE ON report_template_assets
  FOR EACH ROW EXECUTE FUNCTION report_template_append_only();
DROP TRIGGER IF EXISTS trg_rta_no_truncate ON report_template_assets;
CREATE TRIGGER trg_rta_no_truncate BEFORE TRUNCATE ON report_template_assets
  FOR EACH STATEMENT EXECUTE FUNCTION report_template_no_truncate();

DROP TRIGGER IF EXISTS trg_rt_builtin_guard ON report_templates;
CREATE TRIGGER trg_rt_builtin_guard BEFORE UPDATE OR DELETE ON report_templates
  FOR EACH ROW EXECUTE FUNCTION report_template_builtin_guard();

CREATE OR REPLACE FUNCTION pg_temp.rt_canon(j jsonb) RETURNS text
LANGUAGE plpgsql AS $$
BEGIN
  IF jsonb_typeof(j) = 'object' THEN
    RETURN '{' || COALESCE((SELECT string_agg(to_jsonb(e.k)::text || ':' || pg_temp.rt_canon(e.v), ',' ORDER BY e.k COLLATE "C") FROM jsonb_each(j) AS e(k, v)), '') || '}';
  ELSIF jsonb_typeof(j) = 'array' THEN
    RETURN '[' || COALESCE((SELECT string_agg(pg_temp.rt_canon(a.v), ',' ORDER BY a.ord) FROM jsonb_array_elements(j) WITH ORDINALITY AS a(v, ord)), '') || ']';
  END IF;
  RETURN j::text;
END;
$$;

DO $$
DECLARE
  toutes CONSTANT text[] := ARRAY['summary','evidence','timeline','iocs','mitre','killchain','workflow','triage','yara','threat_intel','bookmarks','hayabusa','sigma','custody','dfiq'];
  integre_id integer;
  t record;
  c jsonb;
  secs jsonb;
  ident jsonb;
  contenu jsonb;
  rev_id uuid;
  def_id integer;
BEGIN
  SELECT id INTO integre_id FROM report_templates WHERE origine = 'integre';
  IF integre_id IS NULL THEN
    INSERT INTO report_templates (name, description, config, origine)
    VALUES (
      'Heimdall',
      'Modèle intégré : rendu historique de Heimdall',
      jsonb_build_object(
        'sections', to_jsonb(toutes),
        'organization', 'Heimdall DFIR',
        'classification', 'CONFIDENTIEL',
        'footer_text', '',
        'color_accent', '#00d4ff'
      ),
      'integre'
    )
    RETURNING id INTO integre_id;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM report_template_revisions WHERE template_id = integre_id) THEN
    contenu := jsonb_build_object(
      'format', 'heimdall-report-template',
      'version', 1,
      'rendu', 'heimdall-v1',
      'structure', jsonb_build_object('sections', '[]'::jsonb, 'sections_donnees', to_jsonb(toutes)),
      'style', jsonb_build_object('accent', '#00d4ff'),
      'identite', jsonb_build_object('organisation', 'Heimdall DFIR', 'classification', 'CONFIDENTIEL', 'pied_texte', '')
    );
    INSERT INTO report_template_revisions (template_id, numero, contenu, empreinte)
    VALUES (integre_id, 1, contenu, encode(sha256(convert_to(pg_temp.rt_canon(contenu), 'UTF8')), 'hex'));
  END IF;

  FOR t IN
    SELECT rt.id, rt.config, rt.created_by
    FROM report_templates rt
    WHERE rt.origine <> 'integre'
      AND NOT EXISTS (SELECT 1 FROM report_template_revisions r WHERE r.template_id = rt.id)
    ORDER BY rt.id
  LOOP
    c := t.config;
    IF jsonb_typeof(c) = 'object' AND jsonb_typeof(c -> 'sections') = 'array' THEN
      secs := (
        SELECT COALESCE(jsonb_agg(q.s ORDER BY q.premier), '[]'::jsonb)
        FROM (
          SELECT e.s, min(e.ord) AS premier
          FROM (
            SELECT CASE WHEN jsonb_typeof(x.v) = 'string' THEN x.v #>> '{}' END AS s, x.ord
            FROM jsonb_array_elements(c -> 'sections') WITH ORDINALITY AS x(v, ord)
          ) e
          WHERE e.s = ANY(toutes)
          GROUP BY e.s
        ) q
      );
    ELSE
      secs := to_jsonb(toutes);
    END IF;

    ident := '{}'::jsonb;
    IF jsonb_typeof(c) = 'object' THEN
      IF jsonb_typeof(c -> 'organization') = 'string' AND c ->> 'organization' <> '' AND char_length(c ->> 'organization') <= 120 AND (c ->> 'organization') !~ '[\u0001-\u001f\u007f-\u009f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]' THEN
        ident := ident || jsonb_build_object('organisation', c ->> 'organization');
      END IF;
      IF jsonb_typeof(c -> 'classification') = 'string' AND c ->> 'classification' <> '' AND char_length(c ->> 'classification') <= 60 AND (c ->> 'classification') !~ '[\u0001-\u001f\u007f-\u009f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]' THEN
        ident := ident || jsonb_build_object('classification', c ->> 'classification');
      END IF;
      IF jsonb_typeof(c -> 'footer_text') = 'string' AND c ->> 'footer_text' <> '' AND char_length(c ->> 'footer_text') <= 500
         AND (c ->> 'footer_text') !~ '\{\{|\}\}' AND (c ->> 'footer_text') !~ '[\u0001-\u001f\u007f-\u009f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]' THEN
        ident := ident || jsonb_build_object('pied_texte', c ->> 'footer_text');
      END IF;
    END IF;

    contenu := jsonb_build_object(
      'format', 'heimdall-report-template',
      'version', 1,
      'structure', jsonb_build_object('sections', '[]'::jsonb, 'sections_donnees', secs)
    );
    IF ident <> '{}'::jsonb THEN
      contenu := contenu || jsonb_build_object('identite', ident);
    END IF;
    IF jsonb_typeof(c) = 'object' AND jsonb_typeof(c -> 'color_accent') = 'string' AND (c ->> 'color_accent') ~ '^#[0-9a-fA-F]{6}$' THEN
      contenu := contenu || jsonb_build_object('style', jsonb_build_object('accent', c ->> 'color_accent'));
    END IF;

    INSERT INTO report_template_revisions (template_id, numero, contenu, empreinte, cree_par)
    VALUES (t.id, 1, contenu, encode(sha256(convert_to(pg_temp.rt_canon(contenu), 'UTF8')), 'hex'), t.created_by)
    RETURNING id INTO rev_id;
  END LOOP;

  IF NOT EXISTS (SELECT 1 FROM system_settings WHERE key = 'report_template_default') THEN
    SELECT id INTO def_id FROM report_templates WHERE is_default AND origine <> 'integre' ORDER BY updated_at DESC, id DESC LIMIT 1;
    IF def_id IS NOT NULL THEN
      INSERT INTO system_settings (key, value) VALUES ('report_template_default', jsonb_build_object('template_id', def_id))
      ON CONFLICT (key) DO NOTHING;
    END IF;
  END IF;
END
$$;
