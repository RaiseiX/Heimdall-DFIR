import * as Y from 'yjs';
import { Pool } from 'pg';
import { HASH_ALGO, contenuCanonique, hashContenu } from './reportCanonique';
import {
  SURCOUT_JOURNAL_OCTETS, SURCOUT_LIAISON_OCTETS, SURCOUT_VERSION_OCTETS, depasse, estErreurQuota, lireUsage, plafondOctets, verifierQuota,
} from './reportHistoryQuota';
import logger from '../config/logger';
const { appendAuditRow } = require('./auditChain');

export type Queryable = Pick<Pool, 'query'>;

export type OrigineHistorique = 'editeur' | 'ia' | 'restauration' | 'anterieur';
export type NatureVersion = 'initiale' | 'manuelle' | 'export' | 'avant_restauration' | 'restauration' | 'technique';

export interface ContexteApres {
  caseId: string;
  logSeq: string;
  clientId: number | null;
  ydoc: Uint8Array;
  avantYdoc: Uint8Array | null;
}

export type ApresJournal = (db: Queryable, ctx: ContexteApres) => Promise<void>;

export interface EntreeJournal {
  validations?: Record<string, number>;
  apres?: ApresJournal;
  avantYdoc?: Uint8Array | null;
  userId: string | null;
  origine: OrigineHistorique;
  nature: string;
  sections: string[];
  clientIds: number[];
  carAjoutes: number;
  carSupprimes: number;
  nbUpdates: number;
  debutAt: Date;
  finAt: Date;
  update: Uint8Array;
  morceaux?: Uint8Array[];
  octets?: number;
}

export interface OptionsLiaison {
  userId: string | null;
  origine: OrigineHistorique;
  modele?: string | null;
  versionSource?: string | null;
  sansQuota?: boolean;
}

export interface OptionsVersion {
  nature: NatureVersion;
  libelle?: string | null;
  createdBy?: string | null;
  logSeq?: string | number | null;
  ydoc: Uint8Array;
  doc?: Y.Doc;
  restaureDepuis?: string | null;
  ip?: string | null;
  sansQuota?: boolean;
  modificationsExclues?: boolean;
  templateRevisionId?: string | null;
  diffusion?: 'brouillon' | 'finale' | null;
  sectionsObligatoiresVides?: string[];
}

export const SEUIL_POINT_REPRISE_DEFAUT = 2000;

let seuilPointReprise = SEUIL_POINT_REPRISE_DEFAUT;

export function reglerSeuilPointReprise(n: number): void {
  seuilPointReprise = n;
}

export function lireSeuilPointReprise(): number {
  return seuilPointReprise;
}

export async function verrouillerVersions(db: Queryable, caseId: string): Promise<void> {
  await db.query("SELECT pg_advisory_xact_lock(hashtextextended('report_versions:' || $1::text, 0))", [caseId]);
}

export async function lierClient(db: Queryable, caseId: string, clientId: number, options: OptionsLiaison): Promise<any> {
  const existante = await db.query(
    'SELECT * FROM report_client_bindings WHERE case_id = $1 AND client_id = $2',
    [caseId, clientId],
  );
  if (existante.rows.length > 0) return existante.rows[0];
  if (!options.sansQuota) await verifierQuota(db, caseId, SURCOUT_LIAISON_OCTETS);
  await db.query(
    `INSERT INTO report_client_bindings (case_id, client_id, user_id, origine, modele, version_source)
     VALUES ($1, $2, $3, $4, $5, $6)
     ON CONFLICT (case_id, client_id) DO NOTHING`,
    [caseId, clientId, options.userId, options.origine, options.modele ?? null, options.versionSource ?? null],
  );
  const { rows } = await db.query(
    'SELECT * FROM report_client_bindings WHERE case_id = $1 AND client_id = $2',
    [caseId, clientId],
  );
  return rows[0];
}

export async function lireLiaisons(db: Queryable, caseId: string, clientIds: number[]): Promise<Map<string, any>> {
  const sortie = new Map<string, any>();
  if (clientIds.length === 0) return sortie;
  const { rows } = await db.query(
    'SELECT * FROM report_client_bindings WHERE case_id = $1 AND client_id = ANY($2::bigint[])',
    [caseId, clientIds.map(String)],
  );
  for (const r of rows) sortie.set(String(r.client_id), r);
  return sortie;
}

export async function insererEntreesJournal(db: Queryable, caseId: string, entries: EntreeJournal[]): Promise<string | null> {
  const seqs = await insererEntreesJournalDetail(db, caseId, entries);
  return seqs.length ? seqs[seqs.length - 1] : null;
}

export async function insererEntreesJournalDetail(db: Queryable, caseId: string, entries: EntreeJournal[]): Promise<string[]> {
  const seqs: string[] = [];
  for (const e of entries) {
    const { rows } = await db.query(
      `INSERT INTO report_update_log
         (case_id, user_id, origine, nature, sections, client_ids, car_ajoutes, car_supprimes, nb_updates, debut_at, fin_at, update)
       VALUES ($1, $2, $3, $4, $5::text[], $6::bigint[], $7, $8, $9, $10, $11, $12)
       RETURNING seq`,
      [
        caseId, e.userId, e.origine, e.nature, e.sections, e.clientIds.map(String),
        e.carAjoutes, e.carSupprimes, e.nbUpdates, e.debutAt, e.finAt, Buffer.from(e.update),
      ],
    );
    seqs.push(String(rows[0].seq));
  }
  return seqs;
}

export async function creerVersion(db: Queryable, caseId: string, options: OptionsVersion): Promise<any> {
  await verrouillerVersions(db, caseId);
  const doc = options.doc ?? (() => {
    const d = new Y.Doc();
    Y.applyUpdate(d, options.ydoc);
    return d;
  })();
  const contenu = contenuCanonique(doc);
  const tailleVersion = options.ydoc.length + contenu.length + SURCOUT_VERSION_OCTETS;
  let quotaDepasse = false;
  if (!options.sansQuota) await verifierQuota(db, caseId, tailleVersion);
  else quotaDepasse = depasse(await lireUsage(db, caseId), tailleVersion, plafondOctets());
  let numero: number | null = null;
  if (options.nature !== 'technique') {
    const { rows } = await db.query(
      'SELECT COALESCE(MAX(numero), 0) + 1 AS n FROM report_versions WHERE case_id = $1',
      [caseId],
    );
    numero = Number(rows[0].n);
  }
  const { rows } = await db.query(
    `INSERT INTO report_versions
       (case_id, numero, nature, libelle, created_by, log_seq, ydoc, contenu_canonique, content_hash, hash_algo, restaure_depuis, template_revision_id, diffusion)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
     RETURNING id, case_id, numero, nature, libelle, created_by, log_seq, content_hash, hash_algo, restaure_depuis, template_revision_id, diffusion, created_at`,
    [
      caseId, numero, options.nature, options.libelle ?? null, options.createdBy ?? null,
      options.logSeq ?? null, Buffer.from(options.ydoc), contenu, hashContenu(contenu), HASH_ALGO,
      options.restaureDepuis ?? null, options.templateRevisionId ?? null, options.diffusion ?? null,
    ],
  );
  const version = rows[0];
  await appendAuditRow(db, {
    userId: options.createdBy ?? null,
    action: 'report_version_created',
    entityType: 'report_version',
    entityId: version.id,
    details: {
      case_id: caseId,
      nature: version.nature,
      numero: version.numero,
      libelle: version.libelle,
      log_seq: version.log_seq === null ? null : String(version.log_seq),
      content_hash: version.content_hash,
      hash_algo: version.hash_algo,
      restaure_depuis: version.restaure_depuis,
      template_revision_id: version.template_revision_id,
      ...(version.diffusion ? { diffusion: version.diffusion } : {}),
      ...(Array.isArray(options.sectionsObligatoiresVides) ? { sections_obligatoires_vides: options.sectionsObligatoiresVides } : {}),
      ...(quotaDepasse ? { quota_depasse: true } : {}),
      ...(options.modificationsExclues ? { modifications_non_enregistrees_exclues: true } : {}),
    },
    ipAddress: options.ip ?? null,
  });
  return quotaDepasse ? { ...version, quota_depasse: true } : version;
}

export function hashDepuisYdoc(ydoc: Uint8Array): string {
  const d = new Y.Doc();
  try {
    Y.applyUpdate(d, ydoc);
    return hashContenu(contenuCanonique(d));
  } finally {
    d.destroy();
  }
}

export async function derniereVersion(db: Queryable, caseId: string): Promise<any | null> {
  const { rows } = await db.query(
    `SELECT id, case_id, numero, nature, libelle, created_by, log_seq, content_hash, hash_algo, restaure_depuis, created_at
     FROM report_versions WHERE case_id = $1 ORDER BY created_at DESC, id DESC LIMIT 1`,
    [caseId],
  );
  return rows[0] ?? null;
}

export async function listerVersions(db: Queryable, caseId: string, options: { inclureTechniques?: boolean } = {}): Promise<any[]> {
  const filtre = options.inclureTechniques === false ? "AND nature <> 'technique'" : '';
  const { rows } = await db.query(
    `SELECT id, case_id, numero, nature, libelle, created_by, log_seq, content_hash, hash_algo, restaure_depuis, created_at
     FROM report_versions WHERE case_id = $1 ${filtre} ORDER BY created_at DESC, id DESC`,
    [caseId],
  );
  return rows;
}

export async function dernierSeq(db: Queryable, caseId: string): Promise<string> {
  const { rows } = await db.query('SELECT COALESCE(MAX(seq), 0) AS s FROM report_update_log WHERE case_id = $1', [caseId]);
  return String(rows[0].s);
}

export async function compterDepuisDernierPoint(db: Queryable, caseId: string): Promise<number> {
  const { rows } = await db.query(
    `SELECT count(*)::int AS n FROM report_update_log
     WHERE case_id = $1
       AND nature <> 'relecture'
       AND seq > COALESCE((SELECT MAX(log_seq) FROM report_versions WHERE case_id = $1), 0)`,
    [caseId],
  );
  return rows[0].n;
}

async function transaction<T>(pool: Pool, fn: (c: any) => Promise<T>): Promise<T> {
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    const r = await fn(c);
    await c.query('COMMIT');
    return r;
  } catch (err) {
    await c.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally {
    c.release();
  }
}

export async function assurerVersionInitiale(pool: Pool, caseId: string, doc: Y.Doc): Promise<boolean> {
  return transaction(pool, async (c) => {
    await verrouillerVersions(c, caseId);
    const existe = await c.query('SELECT 1 FROM report_versions WHERE case_id = $1 LIMIT 1', [caseId]);
    if (existe.rows.length > 0) return false;
    const ydoc = Y.encodeStateAsUpdate(doc);
    const fige = new Y.Doc();
    Y.applyUpdate(fige, ydoc);
    await creerVersion(c, caseId, { nature: 'initiale', ydoc, doc: fige, logSeq: await dernierSeq(c, caseId), sansQuota: true });
    for (const clientId of Y.decodeStateVector(Y.encodeStateVector(fige)).keys()) {
      await lierClient(c, caseId, clientId, { userId: null, origine: 'anterieur', sansQuota: true });
    }
    return true;
  });
}

export async function sauvegarderAvecJournal(
  pool: Pool,
  caseId: string,
  options: { sauver: (db: Queryable) => Promise<void>; entries: EntreeJournal[]; ydoc: Uint8Array },
): Promise<void> {
  await transaction(pool, async (c) => {
    await verrouillerVersions(c, caseId);
    const entrants = options.entries.reduce((n, e) => n + e.update.length + SURCOUT_JOURNAL_OCTETS, 0);
    await verifierQuota(c, caseId, entrants);
    await options.sauver(c);
    const seqs = await insererEntreesJournalDetail(c, caseId, options.entries);
    if (seqs.length === 0) return;
    for (let i = 0; i < options.entries.length; i += 1) {
      const e = options.entries[i];
      if (e.apres) {
        await e.apres(c, {
          caseId, logSeq: seqs[i], clientId: e.clientIds.length === 1 ? e.clientIds[0] : null, ydoc: options.ydoc, avantYdoc: e.avantYdoc ?? null,
        });
      }
    }
    await tracerValidations(c, caseId, options.entries, seqs);
    if (await compterDepuisDernierPoint(c, caseId) >= seuilPointReprise) {
      try {
        await creerVersion(c, caseId, { nature: 'technique', ydoc: options.ydoc, logSeq: seqs[seqs.length - 1] });
      } catch (err) {
        if (!estErreurQuota(err)) throw err;
        logger.warn('[reportHistory] version technique omise (quota)', { caseId });
      }
    }
  });
}

async function tracerValidations(c: Queryable, caseId: string, entries: EntreeJournal[], seqs: string[]): Promise<void> {
  const groupes = new Map<string, { userId: string | null; section: string; cars: number; logSeq: string }>();
  entries.forEach((e, i) => {
    if (!e.validations) return;
    for (const [section, cars] of Object.entries(e.validations)) {
      const cle = `${e.userId ?? ''}|${section}`;
      const g = groupes.get(cle);
      if (g) { g.cars += cars; g.logSeq = seqs[i]; } else groupes.set(cle, { userId: e.userId, section, cars, logSeq: seqs[i] });
    }
  });
  for (const g of groupes.values()) {
    await appendAuditRow(c, {
      userId: g.userId,
      action: 'report_ai_validated',
      entityType: 'case',
      entityId: caseId,
      details: { case_id: caseId, section: g.section, nb_car_valides: g.cars, log_seq: g.logSeq },
      ipAddress: null,
    });
  }
}
