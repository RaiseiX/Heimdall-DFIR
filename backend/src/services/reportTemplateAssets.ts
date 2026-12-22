import crypto from 'crypto';
import { Pool } from 'pg';
import { validerImage } from './reportIdentite';
import { ErreurModeleStore, Acteur, Queryable } from './reportTemplatesStore';

const { appendAuditRow } = require('./auditChain');

export const TAILLE_LOGO_MAX = 2 * 1024 * 1024;
export const QUOTA_MODELE = 10 * 1024 * 1024;
export const LOGOS_PAR_MODELE_MAX = 32;
const ATTENTE_VERROU = '3s';

const RE_SHA = /^[0-9a-f]{64}$/;

const STATUT_REFUS: Record<string, number> = { type_refuse: 415, illisible: 422, trop_grande: 422 };

export interface LogoDepose { sha256: string; mime: string; taille: number; largeur: number; hauteur: number; nouveau: boolean }

export async function deposerLogo(pool: Pool, templateId: number, octets: Buffer, acteur: Acteur): Promise<LogoDepose> {
  try {
    return await deposer(pool, templateId, octets, acteur);
  } catch (err) {
    if (err instanceof ErreurModeleStore) {
      const valide = Buffer.isBuffer(octets);
      await appendAuditRow(pool, {
        userId: acteur.userId,
        action: 'report_template_asset_refused',
        entityType: 'report_template',
        entityId: null,
        details: {
          template_id: templateId,
          raison: err.code,
          taille: valide ? octets.length : 0,
          sha256: valide ? crypto.createHash('sha256').update(octets).digest('hex') : null,
        },
        ipAddress: acteur.ip ?? null,
      }).catch(() => {});
    }
    throw err;
  }
}

async function deposer(pool: Pool, templateId: number, octets: Buffer, acteur: Acteur): Promise<LogoDepose> {
  if (!Buffer.isBuffer(octets) || octets.length === 0) throw new ErreurModeleStore(400, 'logo_vide', 'Fichier vide');
  if (octets.length > TAILLE_LOGO_MAX) throw new ErreurModeleStore(413, 'logo_trop_lourd', 'Logo de 2 Mo au plus');
  const image = validerImage(octets);
  if (!image.ok) throw new ErreurModeleStore(STATUT_REFUS[image.raison], `logo_${image.raison}`, 'Logo refuse');
  const sha256 = crypto.createHash('sha256').update(octets).digest('hex');

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query(`SET LOCAL lock_timeout = '${ATTENTE_VERROU}'`);
    let t;
    try {
      t = (await client.query('SELECT id, origine, archive_le FROM report_templates WHERE id = $1 FOR UPDATE', [templateId])).rows[0];
    } catch (err: any) {
      if (err && err.code === '55P03') throw new ErreurModeleStore(503, 'modele_occupe', 'Modele en cours de modification, reessayer');
      throw err;
    }
    if (!t) throw new ErreurModeleStore(404, 'modele_introuvable', 'Template non trouvé');
    if (t.origine === 'integre') throw new ErreurModeleStore(409, 'modele_integre', 'Le modele integre ne peut pas etre modifie');
    if (t.archive_le) throw new ErreurModeleStore(409, 'modele_archive', 'Le modele est archive');

    const existant = (await client.query('SELECT 1 FROM report_template_assets WHERE template_id = $1 AND sha256 = $2', [templateId, sha256])).rows[0];
    if (existant) {
      await client.query('COMMIT');
      return { sha256, mime: image.type, taille: octets.length, largeur: image.largeur, hauteur: image.hauteur, nouveau: false };
    }

    const usage = (await client.query(
      'SELECT count(*)::int AS n, COALESCE(sum(taille), 0)::bigint AS octets FROM report_template_assets WHERE template_id = $1', [templateId])).rows[0];
    if (usage.n >= LOGOS_PAR_MODELE_MAX || Number(usage.octets) + octets.length > QUOTA_MODELE) {
      throw new ErreurModeleStore(409, 'logos_quota', 'Quota de logos du modele atteint');
    }

    await client.query(
      'INSERT INTO report_template_assets (template_id, sha256, mime, taille, octets, cree_par) VALUES ($1, $2, $3, $4, $5, $6)',
      [templateId, sha256, image.type, octets.length, octets, acteur.userId]);
    await appendAuditRow(client, {
      userId: acteur.userId,
      action: 'report_template_asset_added',
      entityType: 'report_template',
      entityId: null,
      details: { template_id: templateId, sha256, mime: image.type, taille: octets.length, largeur: image.largeur, hauteur: image.hauteur },
      ipAddress: acteur.ip ?? null,
    });
    await client.query('COMMIT');
    return { sha256, mime: image.type, taille: octets.length, largeur: image.largeur, hauteur: image.hauteur, nouveau: true };
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

export interface ResultatPurge { supprimes: Array<{ sha256: string; taille: number }>; conserves: number }

export async function purgerLogos(pool: Pool, templateId: number, acteur: Acteur): Promise<ResultatPurge> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query(`SET LOCAL lock_timeout = '${ATTENTE_VERROU}'`);
    let t;
    try {
      t = (await client.query('SELECT id, origine, archive_le FROM report_templates WHERE id = $1 FOR UPDATE', [templateId])).rows[0];
    } catch (err: any) {
      if (err && err.code === '55P03') throw new ErreurModeleStore(503, 'modele_occupe', 'Modele en cours de modification, reessayer');
      throw err;
    }
    if (!t) throw new ErreurModeleStore(404, 'modele_introuvable', 'Template non trouvé');
    if (t.origine === 'integre') throw new ErreurModeleStore(409, 'modele_integre', 'Le modele integre ne peut pas etre modifie');
    if (!t.archive_le) throw new ErreurModeleStore(409, 'modele_non_archive', 'Archiver le modele avant de purger ses logos');

    await client.query("SET LOCAL heimdall.purge_logos = 'on'");
    const { rows } = await client.query(
      `DELETE FROM report_template_assets a
       WHERE a.template_id = $1
         AND NOT EXISTS (
           SELECT 1 FROM report_template_revisions r
           WHERE r.template_id = a.template_id
             AND jsonb_path_exists(r.contenu, '$.identite.pages.**.asset ? (@ == $sha)', jsonb_build_object('sha', a.sha256::text))
             AND (EXISTS (SELECT 1 FROM report_versions v WHERE v.template_revision_id = r.id)
               OR EXISTS (SELECT 1 FROM report_drafts d WHERE d.template_revision_id = r.id)
               OR EXISTS (SELECT 1 FROM report_approval_templates m WHERE m.template_revision_id = r.id)
               OR EXISTS (SELECT 1 FROM reports p WHERE p.template_revision_id = r.id)))
       RETURNING a.sha256, a.taille`,
      [templateId]);
    await client.query("SET LOCAL heimdall.purge_logos = 'off'");
    const conserves = (await client.query('SELECT count(*)::int AS n FROM report_template_assets WHERE template_id = $1', [templateId])).rows[0].n;
    const supprimes = rows.map((r: any) => ({ sha256: String(r.sha256), taille: Number(r.taille) })).sort((x: any, y: any) => x.sha256.localeCompare(y.sha256));
    await appendAuditRow(client, {
      userId: acteur.userId,
      action: 'report_template_assets_purged',
      entityType: 'report_template',
      entityId: null,
      details: { template_id: templateId, supprimes, conserves },
      ipAddress: acteur.ip ?? null,
    });
    await client.query('COMMIT');
    return { supprimes, conserves };
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

export async function lireLogos(db: Queryable, templateId: number, empreintes: string[]): Promise<Map<string, Buffer>> {
  const valides = [...new Set(empreintes.filter((e) => typeof e === 'string' && RE_SHA.test(e)))];
  const sortie = new Map<string, Buffer>();
  if (!valides.length) return sortie;
  const { rows } = await db.query(
    'SELECT sha256, octets FROM report_template_assets WHERE template_id = $1 AND sha256 = ANY($2::text[])', [templateId, valides]);
  for (const r of rows) {
    const octets: Buffer = r.octets;
    if (crypto.createHash('sha256').update(octets).digest('hex') === r.sha256) sortie.set(r.sha256, octets);
  }
  return sortie;
}
