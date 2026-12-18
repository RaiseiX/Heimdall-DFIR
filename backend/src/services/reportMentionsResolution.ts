import { assainirLibelle, estTypeIoc, EMPREINTE_RE } from './reportMentionsModele';
import type { Mention, TypeMention } from './reportMentionsModele';
import { lireEtat, estPret } from './reportMentionsChemins';
import type { EtatIndex } from './reportMentionsChemins';

export const DELAI_RESOLUTION = '5s';
export const MENTIONS_RESOLUTION_MAX = 200;

export type Statut = 'resolue' | 'modifiee' | 'supprimee' | 'introuvable' | 'hors_dossier' | 'en_attente';

export type Resolution = {
  type: TypeMention;
  id: string;
  statut: Statut;
  changements?: string[];
  actuel?: { type?: TypeMention; libelle: string; empreinte?: string };
  empreinte_etat?: 'non_verifiable';
  evidence_id?: string;
  construit_le?: string;
  verifie_le?: string;
  tronque?: true;
};

type Base = { query: (sql: string, params?: unknown[]) => Promise<{ rows: any[] }> };

const cle = (m: { type: string; id: string }): string => `${m.type}:${m.id}`;

export function dedoublonner(mentions: Mention[]): Mention[] {
  const vues = new Set<string>();
  const sortie: Mention[] = [];
  for (const m of mentions) {
    const k = cle(m);
    if (vues.has(k)) continue;
    vues.add(k);
    sortie.push(m);
  }
  return sortie;
}

const empreinteDe = (valeur: unknown): string | null => {
  if (typeof valeur !== 'string') return null;
  const bas = valeur.toLowerCase();
  return EMPREINTE_RE.test(bas) ? bas : null;
};

async function valeursPresentes(db: Base, caseId: string, colonne: 'host_name' | 'user_name', valeurs: string[]): Promise<Set<string>> {
  if (valeurs.length === 0) return new Set();
  const { rows } = await db.query(
    `SELECT v.v AS valeur FROM unnest($2::text[]) AS v(v)
      WHERE EXISTS (SELECT 1 FROM collection_timeline ct WHERE ct.case_id = $1 AND ct.${colonne} = v.v)`,
    [caseId, valeurs],
  );
  return new Set(rows.map((r) => r.valeur as string));
}

async function lignesIoc(db: Base, caseId: string, ids: string[]): Promise<Map<string, { type: string; value: string }>> {
  const sortie = new Map<string, { type: string; value: string }>();
  if (ids.length === 0) return sortie;
  const { rows } = await db.query(
    'SELECT id::text AS id, ioc_type::text AS ioc_type, value FROM iocs WHERE case_id = $1 AND id = ANY($2::uuid[])',
    [caseId, ids],
  );
  for (const r of rows) sortie.set(r.id, { type: r.ioc_type, value: r.value });
  return sortie;
}

async function lignesPreuves(db: Base, caseId: string, ids: string[]): Promise<Map<string, { libelle: string; empreinte: string | null }>> {
  const sortie = new Map<string, { libelle: string; empreinte: string | null }>();
  if (ids.length === 0) return sortie;
  const { rows } = await db.query(
    `SELECT id::text AS id, COALESCE(NULLIF(original_filename, ''), name) AS libelle, hash_sha256
       FROM evidence WHERE case_id = $1 AND id = ANY($2::uuid[])`,
    [caseId, ids],
  );
  for (const r of rows) sortie.set(r.id, { libelle: assainirLibelle(r.libelle ?? ''), empreinte: empreinteDe(r.hash_sha256) });
  return sortie;
}

async function cheminsPresents(db: Base, caseId: string, chemins: string[]): Promise<Map<string, string | null>> {
  const sortie = new Map<string, string | null>();
  if (chemins.length === 0) return sortie;
  const { rows } = await db.query(
    'SELECT path, evidence_id::text AS evidence_id FROM case_mention_paths WHERE case_id = $1 AND path = ANY($2::text[])',
    [caseId, chemins],
  );
  for (const r of rows) sortie.set(r.path, r.evidence_id ?? null);
  return sortie;
}

export async function appartenanceDossier(db: Base, caseId: string, mentions: Mention[]): Promise<boolean> {
  const uniques = dedoublonner(mentions);
  const de = (type: TypeMention) => uniques.filter((m) => m.type === type);
  const hotes = de('hote');
  if (hotes.length) {
    const presents = await valeursPresentes(db, caseId, 'host_name', hotes.map((m) => m.id));
    if (!hotes.every((m) => presents.has(m.id))) return false;
  }
  const comptes = de('compte');
  if (comptes.length) {
    const presents = await valeursPresentes(db, caseId, 'user_name', comptes.map((m) => m.id));
    if (!comptes.every((m) => presents.has(m.id))) return false;
  }
  const iocs = uniques.filter((m) => estTypeIoc(m.type));
  if (iocs.length) {
    const lignes = await lignesIoc(db, caseId, iocs.map((m) => m.id));
    for (const m of iocs) {
      const l = lignes.get(m.id);
      if (!l || l.type !== m.type || l.value !== m.libelle) return false;
    }
  }
  const preuves = de('preuve');
  if (preuves.length) {
    const lignes = await lignesPreuves(db, caseId, preuves.map((m) => m.id));
    for (const m of preuves) {
      const l = lignes.get(m.id);
      if (!l || l.libelle !== m.libelle) return false;
      if (m.empreinte !== undefined && l.empreinte !== m.empreinte) return false;
    }
  }
  const chemins = de('chemin');
  if (chemins.length) {
    const etat = await lireEtat(db, caseId);
    if (!estPret(etat)) return false;
    const presents = await cheminsPresents(db, caseId, chemins.map((m) => m.id));
    if (!chemins.every((m) => presents.has(m.id) && m.libelle === m.id)) return false;
  }
  return true;
}

export async function resoudreMentions(
  db: Base,
  caseId: string,
  mentions: Mention[],
  maintenant: Date = new Date(),
): Promise<{ verifie_le: string; resolutions: Resolution[] }> {
  const uniques = dedoublonner(mentions);
  const verifie_le = maintenant.toISOString();
  if (uniques.length === 0) return { verifie_le, resolutions: [] };

  const hotes = uniques.filter((m) => m.type === 'hote');
  const comptes = uniques.filter((m) => m.type === 'compte');
  const iocs = uniques.filter((m) => estTypeIoc(m.type));
  const preuves = uniques.filter((m) => m.type === 'preuve');

  const hotesPresents = await valeursPresentes(db, caseId, 'host_name', hotes.map((m) => m.id));
  const comptesPresents = await valeursPresentes(db, caseId, 'user_name', comptes.map((m) => m.id));
  const lignesI = await lignesIoc(db, caseId, iocs.map((m) => m.id));
  const lignesP = await lignesPreuves(db, caseId, preuves.map((m) => m.id));
  const chemins = uniques.filter((m) => m.type === 'chemin');
  const etatChemins: EtatIndex | null = chemins.length ? await lireEtat(db, caseId) : null;
  const cheminsConnus = estPret(etatChemins) ? await cheminsPresents(db, caseId, chemins.map((m) => m.id)) : new Map<string, string | null>();

  const iocManquants = iocs.filter((m) => !lignesI.has(m.id)).map((m) => m.id);
  const iocSupprimes = new Set<string>();
  if (iocManquants.length) {
    const { rows } = await db.query(
      `SELECT DISTINCT entity_id::text AS id FROM audit_log
        WHERE action = 'delete_ioc' AND entity_type = 'ioc' AND entity_id = ANY($2::uuid[]) AND details->>'case_id' = $1`,
      [caseId, iocManquants],
    );
    for (const r of rows) iocSupprimes.add(r.id);
  }
  const preuvesManquantes = preuves.filter((m) => !lignesP.has(m.id)).map((m) => m.id);
  const preuvesSupprimees = new Set<string>();
  if (preuvesManquantes.length) {
    const { rows } = await db.query(
      `SELECT DISTINCT lower(target_id) AS id FROM case_deletion_operations
        WHERE case_id = $1 AND operation_type = 'delete_evidence' AND status = 'completed' AND lower(target_id) = ANY($2::text[])`,
      [caseId, preuvesManquantes],
    );
    for (const r of rows) preuvesSupprimees.add(r.id);
  }

  const resolutions: Resolution[] = uniques.map((m): Resolution => {
    const base = { type: m.type, id: m.id };
    if (m.type === 'hote' || m.type === 'compte') {
      const presents = m.type === 'hote' ? hotesPresents : comptesPresents;
      return { ...base, statut: presents.has(m.id) ? 'resolue' : 'introuvable' };
    }
    if (m.type === 'chemin') {
      if (!estPret(etatChemins)) return { ...base, statut: 'en_attente' };
      if (!cheminsConnus.has(m.id)) return { ...base, statut: 'introuvable', ...(etatChemins.tronque ? { tronque: true as const } : {}) };
      const evidenceId = cheminsConnus.get(m.id);
      const date = etatChemins.construit_le ? new Date(etatChemins.construit_le).toISOString() : undefined;
      return {
        ...base,
        statut: 'resolue',
        ...(evidenceId ? { evidence_id: evidenceId } : {}),
        ...(date ? { construit_le: date, verifie_le: date } : {}),
      };
    }
    if (m.type === 'preuve') {
      const l = lignesP.get(m.id);
      if (!l) return { ...base, statut: preuvesSupprimees.has(m.id) ? 'supprimee' : 'hors_dossier' };
      const changements: string[] = [];
      if (l.libelle !== m.libelle) changements.push('libelle');
      const comparable = m.empreinte !== undefined && l.empreinte !== null;
      if (comparable && l.empreinte !== m.empreinte) changements.push('empreinte');
      const etat = comparable ? {} : { empreinte_etat: 'non_verifiable' as const };
      if (changements.length === 0) return { ...base, statut: 'resolue', ...etat };
      const actuel: NonNullable<Resolution['actuel']> = { libelle: l.libelle };
      if (l.empreinte !== null) actuel.empreinte = l.empreinte;
      return { ...base, statut: 'modifiee', changements, actuel, ...etat };
    }
    const l = lignesI.get(m.id);
    if (!l) return { ...base, statut: iocSupprimes.has(m.id) ? 'supprimee' : 'hors_dossier' };
    const changements: string[] = [];
    if (l.value !== m.libelle) changements.push('libelle');
    if (l.type !== m.type) changements.push('type');
    if (changements.length === 0) return { ...base, statut: 'resolue' };
    const actuel: NonNullable<Resolution['actuel']> = { libelle: assainirLibelle(l.value) };
    if (estTypeIoc(l.type)) actuel.type = l.type;
    return { ...base, statut: 'modifiee', changements, actuel };
  });
  return { verifie_le, resolutions };
}
