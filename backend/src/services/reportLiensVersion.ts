import * as crypto from 'crypto';
import { assainirLibelle } from './reportMentionsModele';
import type { Ref } from './reportLiensModele';

type Base = { query: (sql: string, params?: unknown[]) => Promise<{ rows: any[] }> };

export const ID_BIGINT_MAX = 9223372036854775807n;

export type Courant = {
  t: Ref['t'];
  id: string;
  v: string;
  libelle: string;
  ts?: string;
  sha256?: string;
  evidence_id?: string;
  d?: string;
};

export const cleRef = (r: { t: string; id: string }): string => `${r.t}:${r.id}`;

function trier(valeur: unknown): unknown {
  if (Array.isArray(valeur)) return valeur.map(trier);
  if (valeur !== null && typeof valeur === 'object') {
    const sortie: Record<string, unknown> = {};
    for (const cle of Object.keys(valeur as object).sort()) sortie[cle] = trier((valeur as Record<string, unknown>)[cle]);
    return sortie;
  }
  return valeur === undefined ? null : valeur;
}

function jeton(champs: Record<string, unknown>): string {
  return crypto.createHash('sha256').update(JSON.stringify(trier(champs)), 'utf8').digest('hex').slice(0, 16);
}

export function horodatageIso(valeur: unknown): string | null {
  if (valeur === null || valeur === undefined) return null;
  const date = valeur instanceof Date ? valeur : new Date(String(valeur));
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

const texteOuNul = (v: unknown): string | null => (typeof v === 'string' ? v : v === null || v === undefined ? null : String(v));
const empreinteOuNulle = (v: unknown): string | null => (typeof v === 'string' && /^[0-9a-fA-F]{64}$/.test(v) ? v.toLowerCase() : null);

export function jetonEvenement(row: Record<string, any>): string {
  return jeton({
    t: 'evenement',
    timestamp: horodatageIso(row.timestamp),
    timestamp_kind: texteOuNul(row.timestamp_kind),
    artifact_type: texteOuNul(row.artifact_type),
    artifact_name: texteOuNul(row.artifact_name),
    description: texteOuNul(row.description),
    host_name: texteOuNul(row.host_name),
    user_name: texteOuNul(row.user_name),
    process_name: texteOuNul(row.process_name),
    path: texteOuNul(row.path),
    event_id: row.event_id === null || row.event_id === undefined ? null : Number(row.event_id),
    source: texteOuNul(row.source),
    evidence_id: texteOuNul(row.evidence_id),
  });
}

export function jetonPreuve(row: Record<string, any>, analyses: { nombre: number; dernier: unknown } | null | undefined): string {
  return jeton({
    t: 'preuve',
    hash_sha256: empreinteOuNulle(row.hash_sha256),
    nombre: analyses ? Number(analyses.nombre) : 0,
    dernier: analyses ? horodatageIso(analyses.dernier) : null,
    volweb_status: texteOuNul(row.volweb_status),
  });
}

export function jetonIoc(row: Record<string, any>): string {
  return jeton({
    t: 'ioc',
    ioc_type: texteOuNul(row.ioc_type),
    value: texteOuNul(row.value),
    is_malicious: typeof row.is_malicious === 'boolean' ? row.is_malicious : null,
    severity: row.severity === null || row.severity === undefined ? null : Number(row.severity),
  });
}

export const idEvenementInterrogeable = (id: string): boolean => {
  try {
    return BigInt(id) <= ID_BIGINT_MAX;
  } catch {
    return false;
  }
};

const COLONNES_EVENEMENT = `id::text AS id, timestamp, timestamp_kind, artifact_type, artifact_name, description, host_name,
       user_name, process_name, path, event_id, source, evidence_id::text AS evidence_id, dedupe_hash::text AS dedupe_hash`;

function courantEvenement(r: any): Courant {
  const libelle = assainirLibelle(
    (typeof r.description === 'string' && r.description.trim()) || r.artifact_name || r.artifact_type || '',
  );
  const courant: Courant = { t: 'evenement', id: String(r.id), v: jetonEvenement(r), libelle };
  const ts = horodatageIso(r.timestamp);
  if (ts !== null) courant.ts = ts;
  if (typeof r.evidence_id === 'string') courant.evidence_id = r.evidence_id;
  if (typeof r.dedupe_hash === 'string' && /^[0-9a-f]{16}$/.test(r.dedupe_hash)) courant.d = r.dedupe_hash;
  return courant;
}

export async function evenementsParId(db: Base, caseId: string, ids: string[]): Promise<Map<string, Courant>> {
  const sortie = new Map<string, Courant>();
  const sures = ids.filter(idEvenementInterrogeable);
  if (sures.length === 0) return sortie;
  const { rows } = await db.query(
    `SELECT ${COLONNES_EVENEMENT} FROM collection_timeline WHERE case_id = $1 AND id = ANY($2::bigint[])`,
    [caseId, sures],
  );
  for (const r of rows) sortie.set(String(r.id), courantEvenement(r));
  return sortie;
}

export async function evenementsParEmpreinte(db: Base, caseId: string, empreintes: string[]): Promise<Map<string, Courant>> {
  const sortie = new Map<string, Courant>();
  if (empreintes.length === 0) return sortie;
  const { rows } = await db.query(
    `SELECT ${COLONNES_EVENEMENT} FROM collection_timeline WHERE case_id = $1 AND dedupe_hash = ANY($2::bpchar[])`,
    [caseId, empreintes],
  );
  for (const r of rows) {
    const c = courantEvenement(r);
    if (c.d !== undefined) sortie.set(c.d, c);
  }
  return sortie;
}

export async function preuvesParId(db: Base, caseId: string, ids: string[]): Promise<Map<string, Courant>> {
  const sortie = new Map<string, Courant>();
  if (ids.length === 0) return sortie;
  const { rows } = await db.query(
    `SELECT id::text AS id, COALESCE(NULLIF(original_filename, ''), name) AS libelle, hash_sha256, volweb_status
       FROM evidence WHERE case_id = $1 AND id = ANY($2::uuid[])`,
    [caseId, ids],
  );
  const analyses = await db.query(
    `SELECT evidence_id::text AS evidence_id, count(*)::int AS nombre, max(greatest(parsed_at, updated_at)) AS dernier
       FROM parser_results WHERE case_id = $1 AND evidence_id = ANY($2::uuid[]) GROUP BY evidence_id`,
    [caseId, ids],
  );
  const parPreuve = new Map<string, { nombre: number; dernier: unknown }>();
  for (const a of analyses.rows) parPreuve.set(String(a.evidence_id), { nombre: Number(a.nombre), dernier: a.dernier });
  for (const r of rows) {
    const courant: Courant = {
      t: 'preuve',
      id: String(r.id),
      v: jetonPreuve(r, parPreuve.get(String(r.id)) ?? null),
      libelle: assainirLibelle(r.libelle ?? ''),
    };
    const sha = empreinteOuNulle(r.hash_sha256);
    if (sha !== null) courant.sha256 = sha;
    sortie.set(courant.id, courant);
  }
  return sortie;
}

export async function iocsParId(db: Base, caseId: string, ids: string[]): Promise<Map<string, Courant>> {
  const sortie = new Map<string, Courant>();
  if (ids.length === 0) return sortie;
  const { rows } = await db.query(
    `SELECT id::text AS id, ioc_type::text AS ioc_type, value, is_malicious, severity
       FROM iocs WHERE case_id = $1 AND id = ANY($2::uuid[])`,
    [caseId, ids],
  );
  for (const r of rows) {
    sortie.set(String(r.id), { t: 'ioc', id: String(r.id), v: jetonIoc(r), libelle: assainirLibelle(r.value ?? '') });
  }
  return sortie;
}

export async function lireCourants(db: Base, caseId: string, refs: Pick<Ref, 't' | 'id'>[]): Promise<Map<string, Courant>> {
  const ids = (t: Ref['t']) => [...new Set(refs.filter((r) => r.t === t).map((r) => r.id))];
  const sortie = new Map<string, Courant>();
  for (const c of (await evenementsParId(db, caseId, ids('evenement'))).values()) sortie.set(cleRef(c), c);
  for (const c of (await preuvesParId(db, caseId, ids('preuve'))).values()) sortie.set(cleRef(c), c);
  for (const c of (await iocsParId(db, caseId, ids('ioc'))).values()) sortie.set(cleRef(c), c);
  return sortie;
}

export async function versionsCourantes(db: Base, caseId: string, refs: Pick<Ref, 't' | 'id'>[]): Promise<Map<string, string>> {
  const courants = await lireCourants(db, caseId, refs);
  const sortie = new Map<string, string>();
  for (const [cle, c] of courants) sortie.set(cle, c.v);
  return sortie;
}
