import { Pool, PoolClient } from 'pg';
import { semerBrouillonModele } from './modeleDocRegistry';
import { diffConfiance } from './reportConfiance';
import { AUDIENCES } from './reportAudienceModel';
import type { Audience } from './reportAudienceModel';
import type { Confiance } from './reportNeutralisation';
import {
  CandidatResolution, choisirResolution, configDepuisContenu, contenuDepuisConfigLegacy, empreinteContenu, fusionnerConfigLegacy, jsonCanonique, longueurPoints, validerContenu, verifierTexte,
} from './reportTemplates';
import { CATEGORIES } from './docxImport/categories';
const { appendAuditRow } = require('./auditChain');

export type Queryable = Pick<Pool, 'query'>;

export const CLE_DEFAUT = 'report_template_default';
export const AUDIENCE_DEFAULTS_KEY = 'report_template_audiences';
export const VERROU_MODELES = 'report_templates';
export const MAX_REVISIONS = 200;
export const MAX_MODELES = 200;
export const LIMITE_DEFAUT_REVISIONS = 50;
export const LIMITE_DEFAUT_LISTE = 200;
export const LIMITE_MAX = 200;
const RE_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export class ErreurModeleStore extends Error {
  status: number;
  code: string;
  details?: unknown;
  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export interface Acteur { userId: string | null; ip?: string | null }

const COLONNES_MODELE = `
  t.id, t.name, t.description, t.config, t.origine, t.archive_le, t.created_by, t.created_at, t.updated_at,
  u.full_name AS created_by_name,
  lr.numero AS derniere_revision, lr.empreinte AS derniere_empreinte,
  (t.id = COALESCE(
     (SELECT (s.value ->> 'template_id')::int FROM system_settings s WHERE s.key = '${CLE_DEFAUT}'),
     (SELECT i.id FROM report_templates i WHERE i.origine = 'integre')
   )) AS is_default`;

const JOINTURES_MODELE = `
  FROM report_templates t
  LEFT JOIN users u ON u.id = t.created_by
  LEFT JOIN LATERAL (
    SELECT r.numero, r.empreinte FROM report_template_revisions r WHERE r.template_id = t.id ORDER BY r.numero DESC LIMIT 1
  ) lr ON true`;

export async function enTransaction<T>(pool: Pool, fn: (c: PoolClient) => Promise<T>): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const sortie = await fn(client);
    await client.query('COMMIT');
    return sortie;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

const MSG_CARACTERE = 'Caractere interdit (controle, bidirectionnel, invisible ou substitut isole)';

export function nomValide(nom: unknown): string {
  if (typeof nom !== 'string' || !nom.trim() || longueurPoints(nom.trim()) > 255) {
    throw new ErreurModeleStore(400, 'nom_invalide', 'Nom requis (255 caracteres au plus)');
  }
  if (verifierTexte(nom, { multiligne: false })) throw new ErreurModeleStore(400, 'caractere_interdit', MSG_CARACTERE);
  return nom.trim();
}

function descriptionValide(d: unknown): string {
  if (d === undefined || d === null) return '';
  if (typeof d !== 'string' || longueurPoints(d) > 2000) {
    throw new ErreurModeleStore(400, 'description_invalide', 'Description invalide (2000 caracteres au plus)');
  }
  if (verifierTexte(d, { multiligne: true })) throw new ErreurModeleStore(400, 'caractere_interdit', MSG_CARACTERE);
  return d;
}

function extrasLegacy(config: any): Record<string, any> {
  const sortie: Record<string, any> = {};
  if (config && typeof config === 'object' && !Array.isArray(config)) {
    if (typeof config.intro_text === 'string' && longueurPoints(config.intro_text) <= 5000) {
      if (verifierTexte(config.intro_text, { multiligne: true })) throw new ErreurModeleStore(400, 'caractere_interdit', MSG_CARACTERE);
      sortie.intro_text = config.intro_text;
    }
    if (typeof config.use_ai === 'boolean') sortie.use_ai = config.use_ai;
  }
  return sortie;
}

export interface EntreeContenu { contenu?: unknown; configLegacy?: unknown }

function contenuDepuisEntree(e: EntreeContenu): any {
  const aContenu = e.contenu !== undefined;
  const aConfig = e.configLegacy !== undefined;
  if (aContenu === aConfig) {
    throw new ErreurModeleStore(400, 'contenu_requis', 'Fournir soit contenu, soit config');
  }
  if (aConfig) {
    if (!e.configLegacy || typeof e.configLegacy !== 'object' || Array.isArray(e.configLegacy)) {
      throw new ErreurModeleStore(400, 'config_invalide', 'config doit etre un objet');
    }
    return contenuDepuisConfigLegacy(e.configLegacy);
  }
  return e.contenu;
}

export async function assetsDuModele(db: Queryable, templateId: number): Promise<Set<string>> {
  const { rows } = await db.query('SELECT sha256 FROM report_template_assets WHERE template_id = $1', [templateId]);
  return new Set(rows.map((r: any) => String(r.sha256)));
}

async function verifierContenu(db: Queryable, templateId: number | null, contenu: unknown): Promise<void> {
  const assets = templateId === null ? new Set<string>() : await assetsDuModele(db, templateId);
  const r = validerContenu(contenu, { assets });
  if (!r.ok) throw new ErreurModeleStore(400, 'modele_invalide', 'Modele invalide', r.erreurs);
}

export async function lireModele(db: Queryable, id: number): Promise<any | null> {
  const { rows } = await db.query(`SELECT ${COLONNES_MODELE} ${JOINTURES_MODELE} WHERE t.id = $1`, [id]);
  if (!rows[0]) return null;
  const rev = await db.query(
    'SELECT id, numero, contenu, empreinte, cree_par, cree_le FROM report_template_revisions WHERE template_id = $1 ORDER BY numero DESC LIMIT 1',
    [id],
  );
  return { ...rows[0], revision: rev.rows[0] ?? null };
}

export interface Page<T> { rows: T[]; suivant: number | null }

export async function listerModeles(
  db: Queryable,
  { archives = false, limite = LIMITE_DEFAUT_LISTE, curseur = null }: { archives?: boolean; limite?: number; curseur?: number | null } = {},
): Promise<Page<any>> {
  const conditions: string[] = [];
  const params: any[] = [];
  if (!archives) conditions.push('t.archive_le IS NULL');
  if (curseur !== null) { params.push(curseur); conditions.push(`t.id < $${params.length}`); }
  params.push(limite + 1);
  const { rows } = await db.query(
    `SELECT ${COLONNES_MODELE} ${JOINTURES_MODELE} ${conditions.length ? `WHERE ${conditions.join(' AND ')}` : ''} ORDER BY t.id DESC LIMIT $${params.length}`,
    params,
  );
  const page = rows.slice(0, limite);
  return { rows: page, suivant: rows.length > limite ? page[page.length - 1].id : null };
}

export async function listerRevisions(
  db: Queryable,
  templateId: number,
  { limite = LIMITE_DEFAUT_REVISIONS, curseur = null }: { limite?: number; curseur?: number | null } = {},
): Promise<Page<any> | null> {
  const t = await db.query('SELECT 1 FROM report_templates WHERE id = $1', [templateId]);
  if (t.rowCount === 0) return null;
  const { rows } = await db.query(
    `SELECT id, numero, empreinte, cree_par, cree_le FROM report_template_revisions
      WHERE template_id = $1 AND ($2::int IS NULL OR numero < $2) ORDER BY numero DESC LIMIT $3`,
    [templateId, curseur, limite + 1],
  );
  const page = rows.slice(0, limite);
  return { rows: page, suivant: rows.length > limite ? page[page.length - 1].numero : null };
}

export async function lireRevision(db: Queryable, templateId: number, numero: number): Promise<any | null> {
  const { rows } = await db.query(
    'SELECT id, template_id, numero, contenu, empreinte, cree_par, cree_le FROM report_template_revisions WHERE template_id = $1 AND numero = $2',
    [templateId, numero],
  );
  return rows[0] ?? null;
}

async function insererRevision(c: Queryable, templateId: number, numero: number, contenu: any, userId: string | null): Promise<any> {
  const { rows } = await c.query(
    `INSERT INTO report_template_revisions (template_id, numero, contenu, empreinte, cree_par)
     VALUES ($1, $2, $3::jsonb, $4, $5) RETURNING id, numero, contenu, empreinte, cree_par, cree_le`,
    [templateId, numero, JSON.stringify(contenu), empreinteContenu(contenu), userId],
  );
  return rows[0];
}

function detailsNeutralisationCreation(contenu: any): { neutralisation?: { ajoutes: Confiance; retires: Confiance } } {
  const { ajoutes, retires } = diffConfiance(null, contenu?.neutralisation?.confiance);
  if (!ajoutes.domaines.length && !ajoutes.plages.length) return {};
  return { neutralisation: { ajoutes, retires } };
}

export async function creerModele(pool: Pool, options: Acteur & { nom: unknown; description?: unknown } & EntreeContenu): Promise<any> {
  const nom = nomValide(options.nom);
  const description = descriptionValide(options.description);
  const contenu = contenuDepuisEntree(options);
  await verifierContenu(pool, null, contenu);
  const config = configDepuisContenu(contenu, extrasLegacy(options.configLegacy));
  return enTransaction(pool, async (c) => {
    await c.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', [VERROU_MODELES]);
    const total = await c.query('SELECT count(*)::int AS n FROM report_templates WHERE archive_le IS NULL');
    if (total.rows[0].n >= MAX_MODELES) {
      throw new ErreurModeleStore(409, 'modeles_max', `${MAX_MODELES} modeles non archives au plus`);
    }
    const t = await c.query(
      `INSERT INTO report_templates (name, description, config, origine, created_by)
       VALUES ($1, $2, $3::jsonb, 'cree', $4) RETURNING id`,
      [nom, description, JSON.stringify(config), options.userId],
    );
    const id = t.rows[0].id as number;
    const rev = await insererRevision(c, id, 1, contenu, options.userId);
    await appendAuditRow(c, {
      userId: options.userId,
      action: 'report_template_created',
      entityType: 'report_template_rev',
      entityId: rev.id,
      details: { template_id: id, nom, origine: 'cree', numero: 1, empreinte: rev.empreinte, ...detailsNeutralisationCreation(contenu) },
      ipAddress: options.ip ?? null,
    });
    return lireModele(c, id);
  });
}

export interface LogoImporte { sha256: string; mime: string; octets: Buffer }

export interface OptionsImport extends Acteur {
  nom: unknown;
  contenuBrouillon: unknown;
  logos: LogoImporte[];
  sha256Docx: string;
  tailleDocx: number;
  entreesLues: number;
  lignesRapport: number;
  categories: Record<string, number>;
}

function categoriesFixes(brut: Record<string, number>): Record<string, number> {
  const sortie: Record<string, number> = {};
  for (const c of CATEGORIES) {
    const n = brut?.[c];
    if (Number.isInteger(n) && n > 0) sortie[c] = Math.min(n, 100000);
  }
  return sortie;
}

export async function creerModeleImporte(pool: Pool, options: OptionsImport): Promise<{ id: number; nom: string }> {
  const nom = nomValide(options.nom);
  const neutre = contenuDepuisConfigLegacy({});
  const assets = new Set(options.logos.map((l) => l.sha256));
  const verdict = validerContenu(options.contenuBrouillon, { assets });
  if (!verdict.ok) throw new ErreurModeleStore(400, 'modele_invalide', 'Modele invalide', verdict.erreurs);
  const config = configDepuisContenu(neutre, {});
  return enTransaction(pool, async (c) => {
    await c.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', [VERROU_MODELES]);
    const total = await c.query('SELECT count(*)::int AS n FROM report_templates WHERE archive_le IS NULL');
    if (total.rows[0].n >= MAX_MODELES) {
      throw new ErreurModeleStore(409, 'modeles_max', `${MAX_MODELES} modeles non archives au plus`);
    }
    const t = await c.query(
      `INSERT INTO report_templates (name, description, config, origine, created_by)
       VALUES ($1, '', $2::jsonb, 'importe', $3) RETURNING id`,
      [nom, JSON.stringify(config), options.userId],
    );
    const id = t.rows[0].id as number;
    const rev = await insererRevision(c, id, 1, neutre, options.userId);
    for (const l of options.logos) {
      await c.query(
        'INSERT INTO report_template_assets (template_id, sha256, mime, taille, octets, cree_par) VALUES ($1, $2, $3, $4, $5, $6)',
        [id, l.sha256, l.mime, l.octets.length, l.octets, options.userId],
      );
    }
    await semerBrouillonModele(c, id, 1, options.contenuBrouillon, options.userId);
    await appendAuditRow(c, {
      userId: options.userId,
      action: 'report_template_imported',
      entityType: 'report_template_rev',
      entityId: rev.id,
      details: {
        template_id: id,
        nom,
        origine: 'importe',
        sha256_docx: options.sha256Docx,
        taille: options.tailleDocx,
        entrees: options.entreesLues,
        images: options.logos.map((l) => l.sha256).sort(),
        lignes_rapport: options.lignesRapport,
        categories: categoriesFixes(options.categories),
        revision_neutre: { numero: 1, empreinte: rev.empreinte },
        ...detailsNeutralisationCreation(neutre),
      },
      ipAddress: options.ip ?? null,
    });
    return { id, nom };
  });
}

export interface OptionsCreationContenu extends Acteur {
  nom: unknown;
  description?: unknown;
  contenu: unknown;
  logos?: LogoImporte[];
  origine: 'cree' | 'importe';
  action: string;
  details: Record<string, unknown>;
}

export async function creerModeleDepuisContenu(pool: Pool, options: OptionsCreationContenu): Promise<{ id: number; nom: string; empreinte: string }> {
  const nom = nomValide(options.nom);
  const description = descriptionValide(options.description);
  const logos = options.logos ?? [];
  const verdict = validerContenu(options.contenu, { assets: new Set(logos.map((l) => l.sha256)) });
  if (!verdict.ok) throw new ErreurModeleStore(400, 'modele_invalide', 'Modele invalide', verdict.erreurs);
  const config = configDepuisContenu(options.contenu, {});
  return enTransaction(pool, async (c) => {
    await c.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', [VERROU_MODELES]);
    const total = await c.query('SELECT count(*)::int AS n FROM report_templates WHERE archive_le IS NULL');
    if (total.rows[0].n >= MAX_MODELES) {
      throw new ErreurModeleStore(409, 'modeles_max', `${MAX_MODELES} modeles non archives au plus`);
    }
    const t = await c.query(
      `INSERT INTO report_templates (name, description, config, origine, created_by)
       VALUES ($1, $2, $3::jsonb, $4, $5) RETURNING id`,
      [nom, description, JSON.stringify(config), options.origine, options.userId],
    );
    const id = t.rows[0].id as number;
    const rev = await insererRevision(c, id, 1, options.contenu, options.userId);
    for (const l of logos) {
      await c.query(
        'INSERT INTO report_template_assets (template_id, sha256, mime, taille, octets, cree_par) VALUES ($1, $2, $3, $4, $5, $6)',
        [id, l.sha256, l.mime, l.octets.length, l.octets, options.userId],
      );
    }
    await appendAuditRow(c, {
      userId: options.userId,
      action: options.action,
      entityType: 'report_template_rev',
      entityId: rev.id,
      details: { template_id: id, nom, origine: options.origine, numero: 1, empreinte: rev.empreinte, ...detailsNeutralisationCreation(options.contenu), ...options.details },
      ipAddress: options.ip ?? null,
    });
    return { id, nom, empreinte: rev.empreinte as string };
  });
}

async function verrouillerModele(c: Queryable, id: number): Promise<any> {
  const { rows } = await c.query('SELECT * FROM report_templates WHERE id = $1 FOR UPDATE', [id]);
  if (!rows[0]) throw new ErreurModeleStore(404, 'modele_introuvable', 'Template non trouvé');
  return rows[0];
}

function refuserIntegre(t: any) {
  if (t.origine === 'integre') throw new ErreurModeleStore(409, 'modele_integre', 'Le modele integre ne peut pas etre modifie');
}

function refuserArchive(t: any) {
  if (t.archive_le) throw new ErreurModeleStore(409, 'modele_archive', 'Le modele est archive');
}

export interface CollaborationAudit {
  base_numero: number;
  contributeurs: Array<{ user_id: string; champs: string[] }>;
  champs_modifies: string[];
  tronque: boolean;
}

const COLLAB_CONTRIBUTEURS_MAX = 50;
const COLLAB_CHAMPS_MAX = 100;
const COLLAB_MODIFIES_MAX = 300;
const COLLAB_CHAMP_LONGUEUR_MAX = 120;

function collaborationBornee(entree: unknown): CollaborationAudit | null {
  if (!entree || typeof entree !== 'object' || Array.isArray(entree)) return null;
  const e = entree as Record<string, any>;
  if (!Number.isInteger(e.base_numero) || e.base_numero < 1) return null;
  let tronque = e.tronque === true;
  const chaines = (liste: unknown, max: number): string[] => {
    if (!Array.isArray(liste)) return [];
    const propres = liste.filter((c) => typeof c === 'string').map((c: string) => c.slice(0, COLLAB_CHAMP_LONGUEUR_MAX));
    if (propres.length > max || propres.length < liste.length) tronque = true;
    return propres.slice(0, max);
  };
  const sources = Array.isArray(e.contributeurs) ? e.contributeurs : [];
  if (sources.length > COLLAB_CONTRIBUTEURS_MAX) tronque = true;
  const contributeurs = sources
    .filter((c: any) => c && typeof c === 'object' && typeof c.user_id === 'string')
    .slice(0, COLLAB_CONTRIBUTEURS_MAX)
    .map((c: any) => ({ user_id: String(c.user_id).slice(0, 64), champs: chaines(c.champs, COLLAB_CHAMPS_MAX) }));
  return {
    base_numero: e.base_numero,
    contributeurs,
    champs_modifies: chaines(e.champs_modifies, COLLAB_MODIFIES_MAX),
    tronque,
  };
}

export async function reviserModele(
  pool: Pool,
  id: number,
  options: Acteur & { nom?: unknown; description?: unknown; baseNumero?: unknown; collaboration?: unknown } & EntreeContenu,
): Promise<any> {
  if (options.baseNumero !== undefined && !(Number.isInteger(options.baseNumero) && (options.baseNumero as number) >= 1)) {
    throw new ErreurModeleStore(400, 'base_numero_invalide', 'base_numero doit etre un entier positif');
  }
  const entree = contenuDepuisEntree(options);
  const collaboration = options.collaboration === undefined ? null : collaborationBornee(options.collaboration);
  return enTransaction(pool, async (c) => {
    const t = await verrouillerModele(c, id);
    refuserIntegre(t);
    refuserArchive(t);
    const derniere = (await c.query(
      'SELECT id, numero, empreinte, contenu FROM report_template_revisions WHERE template_id = $1 ORDER BY numero DESC LIMIT 1',
      [id],
    )).rows[0];
    if (options.baseNumero !== undefined && derniere && derniere.numero !== options.baseNumero) {
      throw new ErreurModeleStore(409, 'revision_depassee', 'Une autre revision a ete enregistree entre-temps', { derniere: derniere.numero });
    }
    const contenu = options.configLegacy !== undefined && derniere
      ? fusionnerConfigLegacy(derniere.contenu, options.configLegacy)
      : entree;
    await verifierContenu(c, id, contenu);
    const nom = options.nom === undefined ? t.name : nomValide(options.nom);
    const description = options.description === undefined ? (t.description ?? '') : descriptionValide(options.description);
    const extras = options.configLegacy !== undefined ? extrasLegacy(options.configLegacy) : extrasLegacy(t.config);
    const config = configDepuisContenu(contenu, extras);
    const empreinte = empreinteContenu(contenu);
    const revisionCreee = !derniere || derniere.empreinte !== empreinte;
    const metaChangee = nom !== t.name || description !== (t.description ?? '') || jsonCanonique(config) !== jsonCanonique(t.config);
    if (!revisionCreee && !metaChangee) {
      return { ...(await lireModele(c, id)), inchangee: true };
    }
    let revision = derniere;
    if (revisionCreee) {
      const n = await c.query('SELECT count(*)::int AS n FROM report_template_revisions WHERE template_id = $1', [id]);
      if (n.rows[0].n >= MAX_REVISIONS) {
        throw new ErreurModeleStore(409, 'revisions_max', `${MAX_REVISIONS} revisions au plus par modele`);
      }
      revision = await insererRevision(c, id, (derniere?.numero ?? 0) + 1, contenu, options.userId);
    }
    await c.query(
      'UPDATE report_templates SET name = $1, description = $2, config = $3::jsonb, updated_at = NOW() WHERE id = $4',
      [nom, description, JSON.stringify(config), id],
    );
    const diffBrut = diffConfiance(derniere?.contenu?.neutralisation?.confiance, contenu?.neutralisation?.confiance);
    const diffNeutralisation = [diffBrut.ajoutes, diffBrut.retires].some((l) => l.domaines.length || l.plages.length) ? diffBrut : null;
    const shaDepuisImport = revisionCreee && t.origine === 'importe' && revision.numero === 2 ? await sha256Import(c, id) : null;
    await appendAuditRow(c, {
      userId: options.userId,
      action: 'report_template_revised',
      entityType: 'report_template_rev',
      entityId: revision.id,
      details: {
        template_id: id,
        numero: revision.numero,
        empreinte: revision.empreinte ?? empreinte,
        empreinte_precedente: derniere ? derniere.empreinte : null,
        revision_creee: revisionCreee,
        nom_avant: t.name,
        nom_apres: nom,
        description_avant: t.description ?? '',
        description_apres: description,
        ...(collaboration ? { collaboration } : {}),
        ...(diffNeutralisation ? { neutralisation: diffNeutralisation } : {}),
        ...(shaDepuisImport ? { depuis_import: { sha256_docx: shaDepuisImport } } : {}),
      },
      ipAddress: options.ip ?? null,
    });
    return { ...(await lireModele(c, id)), inchangee: false };
  });
}

export async function majIdentiteModele(
  pool: Pool,
  id: number,
  options: Acteur & { nom?: unknown; description?: unknown },
): Promise<any> {
  return enTransaction(pool, async (c) => {
    const t = await verrouillerModele(c, id);
    refuserIntegre(t);
    refuserArchive(t);
    const nom = options.nom === undefined ? t.name : nomValide(options.nom);
    const description = options.description === undefined ? (t.description ?? '') : descriptionValide(options.description);
    const derniere = (await c.query(
      'SELECT id, numero, empreinte FROM report_template_revisions WHERE template_id = $1 ORDER BY numero DESC LIMIT 1',
      [id],
    )).rows[0];
    if (nom === t.name && description === (t.description ?? '')) return lireModele(c, id);
    await c.query('UPDATE report_templates SET name = $1, description = $2, updated_at = NOW() WHERE id = $3', [nom, description, id]);
    await appendAuditRow(c, {
      userId: options.userId,
      action: 'report_template_revised',
      entityType: 'report_template_rev',
      entityId: derniere ? derniere.id : null,
      details: {
        template_id: id,
        numero: derniere ? derniere.numero : null,
        empreinte: derniere ? derniere.empreinte : null,
        empreinte_precedente: derniere ? derniere.empreinte : null,
        revision_creee: false,
        nom_avant: t.name,
        nom_apres: nom,
        description_avant: t.description ?? '',
        description_apres: description,
      },
      ipAddress: options.ip ?? null,
    });
    return lireModele(c, id);
  });
}

export function logosCites(contenu: any): string[] {
  const sortie = new Set<string>();
  const parcourir = (v: any, profondeur: number) => {
    if (profondeur > 8 || !v || typeof v !== 'object') return;
    if (Array.isArray(v)) { for (const e of v) parcourir(e, profondeur + 1); return; }
    for (const [k, x] of Object.entries(v)) {
      if (k === 'asset' && typeof x === 'string' && /^[0-9a-f]{64}$/.test(x)) sortie.add(x);
      else parcourir(x, profondeur + 1);
    }
  };
  parcourir(contenu?.identite?.pages, 0);
  return [...sortie];
}

function nomDeCopie(source: string): string {
  const prefixe = 'Copie de ';
  const points = Array.from(prefixe + source);
  return points.length <= 255 ? points.join('') : points.slice(0, 254).join('') + '…';
}

async function sha256Import(c: Queryable, templateId: number): Promise<string | null> {
  const { rows } = await c.query(
    "SELECT details->>'sha256_docx' AS sha FROM audit_log WHERE action = 'report_template_imported' AND details->>'template_id' = $1 ORDER BY seq ASC LIMIT 1",
    [String(templateId)],
  );
  const sha = rows[0]?.sha;
  return typeof sha === 'string' && /^[0-9a-f]{64}$/.test(sha) ? sha : null;
}

async function remonterImport(c: Queryable, departId: number): Promise<number | null> {
  let courant: number | null = departId;
  for (let i = 0; i < 20 && courant !== null; i += 1) {
    const t: { origine: string; template_id: number | null } | undefined = (await c.query(
      `SELECT t.origine, (SELECT r.template_id FROM report_template_revisions r WHERE r.id = t.duplique_de) AS template_id
         FROM report_templates t WHERE t.id = $1`,
      [courant],
    )).rows[0];
    if (!t) return null;
    if (t.origine === 'importe') return courant;
    courant = t.template_id;
  }
  return null;
}

export async function dupliquerModele(pool: Pool, sourceId: number, options: Acteur & { nom?: unknown }): Promise<any> {
  const nomDemande = options.nom === undefined || options.nom === null || options.nom === '' ? null : nomValide(options.nom);
  return enTransaction(pool, async (c) => {
    await c.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', [VERROU_MODELES]);
    const source = (await c.query('SELECT id, name, description, config, origine FROM report_templates WHERE id = $1 FOR SHARE', [sourceId])).rows[0];
    if (!source) throw new ErreurModeleStore(404, 'modele_introuvable', 'Template non trouvé');
    const rev = (await c.query(
      'SELECT id, numero, contenu, empreinte FROM report_template_revisions WHERE template_id = $1 ORDER BY numero DESC LIMIT 1', [sourceId])).rows[0];
    if (!rev) throw new ErreurModeleStore(409, 'modele_sans_revision', 'Le modele source n a pas de revision');
    const total = await c.query('SELECT count(*)::int AS n FROM report_templates WHERE archive_le IS NULL');
    if (total.rows[0].n >= MAX_MODELES) {
      throw new ErreurModeleStore(409, 'modeles_max', `${MAX_MODELES} modeles non archives au plus`);
    }
    const nom = nomDemande ?? nomValide(nomDeCopie(source.name));
    const config = configDepuisContenu(rev.contenu, extrasLegacy(source.config));
    const t = await c.query(
      `INSERT INTO report_templates (name, description, config, origine, created_by, duplique_de)
       VALUES ($1, $2, $3::jsonb, 'cree', $4, $5) RETURNING id`,
      [nom, source.description ?? '', JSON.stringify(config), options.userId, rev.id],
    );
    const id = t.rows[0].id as number;
    const copie = await insererRevision(c, id, 1, rev.contenu, options.userId);
    const cites = logosCites(rev.contenu);
    const logos = cites.length ? await c.query(
      `INSERT INTO report_template_assets (template_id, sha256, mime, taille, octets, cree_par)
       SELECT $1, sha256, mime, taille, octets, $2 FROM report_template_assets WHERE template_id = $3 AND sha256 = ANY($4::text[])`,
      [id, options.userId, sourceId, cites],
    ) : { rowCount: 0 };
    const origineImport = await remonterImport(c, sourceId);
    const shaImport = origineImport === null ? null : await sha256Import(c, origineImport);
    await appendAuditRow(c, {
      userId: options.userId,
      action: 'report_template_duplicated',
      entityType: 'report_template_rev',
      entityId: copie.id,
      details: {
        template_id: id, nom, source_template_id: sourceId, source_revision_id: rev.id, source_numero: rev.numero,
        empreinte: copie.empreinte, logos_copies: logos.rowCount ?? 0,
        source_origine: source.origine,
        ...(origineImport !== null ? { import_template_id: origineImport, ...(shaImport ? { sha256_docx: shaImport } : {}) } : {}),
      },
      ipAddress: options.ip ?? null,
    });
    return lireModele(c, id);
  });
}

export async function lireDefautPlateforme(db: Queryable): Promise<number | null> {
  const { rows } = await db.query('SELECT value FROM system_settings WHERE key = $1', [CLE_DEFAUT]);
  const v = rows[0]?.value?.template_id;
  return Number.isInteger(v) ? v : null;
}

export async function getAudienceDefaults(db: Queryable): Promise<Record<Audience, number | null>> {
  const { rows } = await db.query('SELECT value FROM system_settings WHERE key = $1', [AUDIENCE_DEFAULTS_KEY]);
  const value = rows[0]?.value;
  return Object.fromEntries(AUDIENCES.map((a) => [a, Number.isInteger(value?.[a]) ? value[a] : null])) as Record<Audience, number | null>;
}

export async function requireSelectableTemplate(c: Queryable, templateId: number): Promise<void> {
  refuserArchive(await verrouillerModele(c, templateId));
  const rev = await c.query('SELECT 1 FROM report_template_revisions WHERE template_id = $1 LIMIT 1', [templateId]);
  if (rev.rowCount === 0) throw new ErreurModeleStore(409, 'modele_sans_revision', 'Le modele n\'a aucune revision');
}

export async function archiverModele(pool: Pool, id: number, options: Acteur): Promise<any> {
  return enTransaction(pool, async (c) => {
    await c.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', [VERROU_MODELES]);
    const t = await verrouillerModele(c, id);
    refuserIntegre(t);
    refuserArchive(t);
    if ((await lireDefautPlateforme(c)) === id || Object.values(await getAudienceDefaults(c)).includes(id)) {
      throw new ErreurModeleStore(409, 'modele_defaut', 'Le modele est le defaut de la plateforme');
    }
    await c.query('UPDATE report_templates SET archive_le = NOW(), updated_at = NOW() WHERE id = $1', [id]);
    await appendAuditRow(c, {
      userId: options.userId,
      action: 'report_template_archived',
      entityType: 'report_template',
      entityId: null,
      details: { template_id: id, nom: t.name },
      ipAddress: options.ip ?? null,
    });
    return lireModele(c, id);
  });
}

export async function definirDefaut(pool: Pool, templateId: number, options: Acteur): Promise<{ template_id: number }> {
  return enTransaction(pool, async (c) => {
    await c.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', [VERROU_MODELES]);
    const t = await verrouillerModele(c, templateId);
    refuserArchive(t);
    const rev = await c.query('SELECT 1 FROM report_template_revisions WHERE template_id = $1 LIMIT 1', [templateId]);
    if (rev.rowCount === 0) throw new ErreurModeleStore(409, 'modele_sans_revision', 'Le modele n\'a aucune revision');
    const avant = await lireDefautPlateforme(c);
    await c.query(
      `INSERT INTO system_settings (key, value, updated_at, updated_by) VALUES ($1, $2::jsonb, NOW(), $3)
       ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW(), updated_by = EXCLUDED.updated_by`,
      [CLE_DEFAUT, JSON.stringify({ template_id: templateId }), options.userId],
    );
    await appendAuditRow(c, {
      userId: options.userId,
      action: 'report_template_default_set',
      entityType: 'report_template',
      entityId: null,
      details: { avant, apres: templateId },
      ipAddress: options.ip ?? null,
    });
    return { template_id: templateId };
  });
}

export async function definirModeleAffaire(
  pool: Pool,
  caseId: string,
  templateId: number | null,
  options: Acteur,
): Promise<{ case_id: string; template_id: number | null }> {
  return enTransaction(pool, async (c) => {
    const cas = await c.query('SELECT report_template_id FROM cases WHERE id = $1 FOR UPDATE', [caseId]);
    if (!cas.rows[0]) throw new ErreurModeleStore(404, 'dossier_introuvable', 'Dossier introuvable');
    const avant = cas.rows[0].report_template_id ?? null;
    if (templateId !== null) {
      const t = await verrouillerModele(c, templateId);
      refuserArchive(t);
      const rev = await c.query('SELECT 1 FROM report_template_revisions WHERE template_id = $1 LIMIT 1', [templateId]);
      if (rev.rowCount === 0) throw new ErreurModeleStore(409, 'modele_sans_revision', 'Le modele n\'a aucune revision');
    }
    await c.query('UPDATE cases SET report_template_id = $1 WHERE id = $2', [templateId, caseId]);
    await appendAuditRow(c, {
      userId: options.userId,
      action: 'case_report_template_set',
      entityType: 'case',
      entityId: caseId,
      details: { case_id: caseId, avant, apres: templateId },
      ipAddress: options.ip ?? null,
    });
    return { case_id: caseId, template_id: templateId };
  });
}

export async function choisirRevisionRapport(
  pool: Pool,
  caseId: string,
  revisionId: string | null,
  options: Acteur,
): Promise<{ case_id: string; revision_id: string | null }> {
  if (revisionId !== null && (typeof revisionId !== 'string' || !RE_UUID.test(revisionId))) {
    throw new ErreurModeleStore(404, 'revision_introuvable', 'Revision introuvable');
  }
  return enTransaction(pool, async (c) => {
    const d = await c.query('SELECT template_revision_id FROM report_drafts WHERE case_id = $1 FOR UPDATE', [caseId]);
    if (!d.rows[0]) throw new ErreurModeleStore(404, 'brouillon_absent', 'Brouillon de rapport introuvable');
    const avant = d.rows[0].template_revision_id ?? null;
    let details: Record<string, any> = { case_id: caseId, revision_avant: avant, revision_apres: null, template_id: null, numero: null, empreinte: null };
    if (revisionId !== null) {
      const { rows } = await c.query(
        `SELECT r.id, r.numero, r.empreinte, r.template_id, t.archive_le
           FROM report_template_revisions r JOIN report_templates t ON t.id = r.template_id WHERE r.id = $1`,
        [revisionId],
      );
      if (!rows[0]) throw new ErreurModeleStore(404, 'revision_introuvable', 'Revision introuvable');
      if (rows[0].archive_le && rows[0].id !== avant) throw new ErreurModeleStore(409, 'modele_archive', 'Le modele est archive');
      details = {
        case_id: caseId, revision_avant: avant, revision_apres: rows[0].id,
        template_id: rows[0].template_id, numero: rows[0].numero, empreinte: rows[0].empreinte,
      };
    }
    await c.query('UPDATE report_drafts SET template_revision_id = $1 WHERE case_id = $2', [revisionId, caseId]);
    await appendAuditRow(c, {
      userId: options.userId,
      action: 'report_template_selected',
      entityType: 'case',
      entityId: caseId,
      details,
      ipAddress: options.ip ?? null,
    });
    return { case_id: caseId, revision_id: revisionId };
  });
}

function candidat(r: any): CandidatResolution | null {
  if (!r) return null;
  return {
    revisionId: r.revision_id,
    template_id: r.template_id,
    nom: r.nom,
    numero: r.numero,
    contenu: r.contenu,
    empreinte: r.empreinte,
  };
}

const SELECT_REVISION = `
  SELECT r.id AS revision_id, r.template_id, t.name AS nom, r.numero, r.contenu, r.empreinte
    FROM report_template_revisions r JOIN report_templates t ON t.id = r.template_id`;

const DERNIERE_DU_MODELE = `${SELECT_REVISION} WHERE r.template_id = $1 ORDER BY r.numero DESC LIMIT 1`;

export async function getLatestRevision(db: Queryable, templateId: number): Promise<any | null> {
  return (await db.query(DERNIERE_DU_MODELE, [templateId])).rows[0] ?? null;
}

export async function resoudreModele(db: Queryable, caseId: string): Promise<any> {
  const rapport = (await db.query(
    `${SELECT_REVISION} JOIN report_drafts d ON d.template_revision_id = r.id WHERE d.case_id = $1`,
    [caseId],
  )).rows[0];
  const cas = (await db.query('SELECT report_template_id FROM cases WHERE id = $1', [caseId])).rows[0];
  const affaire = cas?.report_template_id ? (await db.query(DERNIERE_DU_MODELE, [cas.report_template_id])).rows[0] : null;
  const defautId = await lireDefautPlateforme(db);
  const plateforme = defautId ? (await db.query(DERNIERE_DU_MODELE, [defautId])).rows[0] : null;
  const integre = (await db.query(
    `${SELECT_REVISION} WHERE t.origine = 'integre' ORDER BY r.numero DESC LIMIT 1`,
  )).rows[0];
  const choix = choisirResolution({
    rapport: candidat(rapport), affaire: candidat(affaire), plateforme: candidat(plateforme), integre: candidat(integre),
  });
  const { source, revisionId, template_id, nom, numero, contenu, empreinte } = choix;
  return { source, template_id, nom, revision_id: revisionId, numero, contenu, empreinte };
}

export async function dossierExiste(db: Queryable, caseId: string): Promise<boolean> {
  const { rowCount } = await db.query('SELECT 1 FROM cases WHERE id = $1', [caseId]);
  return (rowCount ?? 0) > 0;
}
