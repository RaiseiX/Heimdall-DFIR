import { UUID_MIN_RE } from './reportMentionsModele';

export const CHEMINS_MAX = 2_000_000;
export const DELAI_ETAT = '3s';
export const NOM_FILE = 'mention-index-jobs';
export const NOM_JOB = 'chemins';
export const INTERVALLE_CONTROLE_MS = 10_000;
export const DELAI_ERREUR_MS = 60_000;
export const DELAI_CONSTRUCTION_PERIMEE_MS = 30 * 60_000;

export type EtatIndex = {
  statut: 'construction' | 'pret' | 'erreur';
  signature: string;
  nb_chemins: number;
  tronque: boolean;
  construit_le: Date | null;
  updated_at: Date;
};

type Base = { query: (sql: string, params?: unknown[]) => Promise<{ rows: any[] }> };

export const identifiantJob = (caseId: string): string => `chemins-${caseId}`;

export async function calculerSignature(db: Base, caseId: string): Promise<string> {
  const { rows } = await db.query(
    `SELECT (SELECT count(*) FROM parser_results WHERE case_id = $1)::text AS n,
            (SELECT max(updated_at)::text FROM parser_results WHERE case_id = $1) AS maj,
            (SELECT COALESCE(sum(record_count), 0) FROM parser_results WHERE case_id = $1)::text AS lignes,
            (SELECT count(*) FROM evidence WHERE case_id = $1)::text AS preuves`,
    [caseId],
  );
  const r = rows[0];
  return `pr:${r.n}:${r.maj ?? ''}:${r.lignes};ev:${r.preuves}`;
}

export async function lireEtat(db: Base, caseId: string): Promise<EtatIndex | null> {
  const { rows } = await db.query(
    `SELECT statut, signature, nb_chemins, tronque, construit_le, updated_at
       FROM case_mention_index_state WHERE case_id = $1`,
    [caseId],
  );
  return rows.length === 0 ? null : (rows[0] as EtatIndex);
}

export const estPret = (etat: EtatIndex | null | undefined): etat is EtatIndex => !!etat && etat.statut === 'pret';

type File = {
  getJob: (id: string) => Promise<{ getState: () => Promise<string>; remove: () => Promise<unknown> } | null | undefined>;
  add: (nom: string, donnees: { caseId: string }, options: { jobId: string }) => Promise<unknown>;
};

export type DepsDeclenchement = { queue?: File; maintenant?: () => number };

export type IssueDeclenchement = 'invalide' | 'limite' | 'inutile' | 'attente' | 'en_cours' | 'ajoute';

const derniersControles = new Map<string, number>();
const CONTROLES_MAX = 500;

export function reinitialiserDeclencheur(): void {
  derniersControles.clear();
}

function fileParDefaut(): File {
  return require('../config/queue').mentionIndexQueue;
}

async function ajouterJob(file: File, caseId: string): Promise<IssueDeclenchement> {
  const id = identifiantJob(caseId);
  const existant = await file.getJob(id);
  if (existant) {
    const etat = await existant.getState();
    if (etat !== 'completed' && etat !== 'failed') return 'en_cours';
    await existant.remove();
  }
  await file.add(NOM_JOB, { caseId }, { jobId: id });
  return 'ajoute';
}

async function lireEtatEtSignature(pool: any, caseId: string): Promise<{ etat: EtatIndex | null; signature: string }> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN READ ONLY');
    await client.query(`SET LOCAL statement_timeout = '${DELAI_ETAT}'`);
    const etat = await lireEtat(client, caseId);
    const signature = await calculerSignature(client, caseId);
    await client.query('COMMIT');
    return { etat, signature };
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally {
    client.release();
  }
}

export async function declencherChemins(pool: any, caseId: string, deps: DepsDeclenchement = {}): Promise<IssueDeclenchement> {
  if (typeof caseId !== 'string' || !UUID_MIN_RE.test(caseId)) return 'invalide';
  const maintenant = (deps.maintenant ?? Date.now)();
  const dernier = derniersControles.get(caseId);
  if (dernier !== undefined && maintenant - dernier < INTERVALLE_CONTROLE_MS) return 'limite';
  derniersControles.delete(caseId);
  derniersControles.set(caseId, maintenant);
  while (derniersControles.size > CONTROLES_MAX) derniersControles.delete(derniersControles.keys().next().value as string);

  const { etat, signature } = await lireEtatEtSignature(pool, caseId);

  if (etat) {
    const age = maintenant - new Date(etat.updated_at).getTime();
    if (etat.statut === 'erreur' && age < DELAI_ERREUR_MS) return 'attente';
    if (etat.statut === 'construction' && age < DELAI_CONSTRUCTION_PERIMEE_MS) return 'attente';
    if (etat.statut === 'pret' && etat.signature === signature) return 'inutile';
  }
  return ajouterJob(deps.queue ?? fileParDefaut(), caseId);
}
