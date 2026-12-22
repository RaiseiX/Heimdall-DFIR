import { lectureSeule } from './reportMentionsRecherche';
import { horodatageIso, idEvenementInterrogeable } from './reportLiensVersion';
import { lireNumeros } from './reportPieces';
import { blocValide, canonique, empreinteDe, figeValide, BLOCS_UPDATE_MAX, BLOCS_DOC_MAX, FENETRE_CARNET_MS } from './reportBlocsModele';
import type { BlocSource, Fige, RefBloc, TypeBloc } from './reportBlocsModele';

type Base = { query: (sql: string, params?: unknown[]) => Promise<{ rows: any[] }> };

export const DELAI_BLOCS = '3s';

export type Recalcul = { statut: 'ok'; fige: Fige } | { statut: 'hors_dossier' } | { statut: 'invalide' } | { statut: 'trop_gros' };
export type StatutFraicheur = 'a_jour' | 'modifiee' | 'supprimee';
export type ActeurBloc = { auteur: string; maintenant?: number };
export type RefFraicheur = { type: TypeBloc; ref: RefBloc; empreinte: string };
export type VerdictBlocs = { ok: true } | { ok: false; raison: 'bloc_hors_dossier' | 'bloc_fige_invalide' | 'blocs' | 'carnet_volumineux' };

const HORS: Recalcul = { statut: 'hors_dossier' };
const INVALIDE: Recalcul = { statut: 'invalide' };
const TROP_GROS: Recalcul = { statut: 'trop_gros' };
const FENETRE_FIGE_LE_MS = 120_000;
const CARNET_CONTENU_OCTETS_MAX = 2 * 1024 * 1024;
const CARNET_TEXTE_MIN = 20;
const HEX64_RE = /^[0-9a-f]{64}$/;

const texteOuNul = (v: unknown): string | null => (typeof v === 'string' ? v : v === null || v === undefined ? null : String(v));
function parId(rows: any[], ids: string[]): Map<string, any> {
  if (rows.length === 1 && ids.length === 1 && (rows[0].id === undefined || rows[0].id === null)) return new Map([[ids[0], rows[0]]]);
  return new Map(rows.map((r) => [String(r.id), r]));
}
const normaliser = (s: string): string => s.replace(/\s+/g, ' ').trim();
export const texteCarnetSuffisant = (texte: unknown): boolean => normaliser(String(texte ?? '')).length >= CARNET_TEXTE_MIN;

function certifier(type: TypeBloc, fige: Fige): Recalcul {
  return figeValide(type, fige) ? { statut: 'ok', fige } : INVALIDE;
}

type Entree = { type: TypeBloc; ref: RefBloc; fige?: Fige };
type Lecture = { memoCarnet: Promise<ContenuCarnet> | null };
type ContenuCarnet = { statut: 'absent' } | { statut: 'trop_gros' } | { statut: 'ok'; contenu: string };

const cleDe = (e: Entree): string => `${e.type}\u0000${JSON.stringify(e.ref ?? null)}\u0000${e.type === 'carnet' && e.fige ? canonique(e.fige) : ''}`;

async function lotIoc(db: Base, caseId: string, ids: string[]): Promise<Map<string, Recalcul>> {
  const sortie = new Map<string, Recalcul>();
  if (ids.length === 0) return sortie;
  const { rows } = await db.query(
    'SELECT id::text AS id, value, ioc_type::text AS ioc_type, is_malicious FROM iocs WHERE case_id = $1 AND id = ANY($2::uuid[])',
    [caseId, ids],
  );
  const lignes = parId(rows, ids);
  for (const id of ids) {
    const r = lignes.get(id);
    sortie.set(id, !r ? HORS : certifier('ioc', {
      valeur: String(r.value ?? ''),
      type: String(r.ioc_type ?? ''),
      malveillant: typeof r.is_malicious === 'boolean' ? r.is_malicious : null,
    }));
  }
  return sortie;
}

async function lotPreuve(db: Base, caseId: string, ids: string[]): Promise<Map<string, Recalcul>> {
  const sortie = new Map<string, Recalcul>();
  if (ids.length === 0) return sortie;
  const { rows } = await db.query(
    `SELECT id::text AS id, COALESCE(NULLIF(original_filename, ''), name) AS nom, hash_sha256, created_at
       FROM evidence WHERE case_id = $1 AND id = ANY($2::uuid[])`,
    [caseId, ids],
  );
  const lignes = parId(rows, ids);
  const numeros = lignes.size > 0 ? await lireNumeros(db, caseId, Array.from(lignes.keys())) : new Map<string, number>();
  for (const id of ids) {
    const r = lignes.get(id);
    if (!r) {
      sortie.set(id, HORS);
      continue;
    }
    const sha = typeof r.hash_sha256 === 'string' ? r.hash_sha256.toLowerCase() : '';
    const verseeLe = horodatageIso(r.created_at);
    if (!HEX64_RE.test(sha) || verseeLe === null) {
      sortie.set(id, INVALIDE);
      continue;
    }
    sortie.set(id, certifier('preuve', { nom: String(r.nom ?? ''), sha256: sha, verseeLe, piece: numeros.get(String(r.id)) ?? null }));
  }
  return sortie;
}

async function lotEvenement(db: Base, caseId: string, refs: { id: string; d?: string }[]): Promise<Map<string, Recalcul>> {
  const sortie = new Map<string, Recalcul>();
  const ids = Array.from(new Set(refs.filter((r) => idEvenementInterrogeable(r.id)).map((r) => r.id)));
  let parId = new Map<string, any>();
  if (ids.length > 0) {
    const { rows } = await db.query(
      `SELECT id::text AS id, timestamp, host_name, user_name, description, path, source, dedupe_hash::text AS dedupe_hash
         FROM collection_timeline WHERE case_id = $1 AND id = ANY($2::bigint[])`,
      [caseId, ids],
    );
    parId = new Map<string, any>(rows.map((r) => [String(r.id), r]));
  }
  for (const ref of refs) {
    const cle = JSON.stringify(ref);
    const r = idEvenementInterrogeable(ref.id) ? parId.get(ref.id) : undefined;
    if (!r || (ref.d !== undefined && r.dedupe_hash !== ref.d)) {
      sortie.set(cle, HORS);
      continue;
    }
    sortie.set(cle, certifier('evenement', {
      horodatage: horodatageIso(r.timestamp),
      hote: texteOuNul(r.host_name),
      utilisateur: texteOuNul(r.user_name),
      description: texteOuNul(r.description),
      chemin: texteOuNul(r.path),
      source: texteOuNul(r.source),
    }));
  }
  return sortie;
}

async function lotTechnique(db: Base, caseId: string, ids: string[]): Promise<Map<string, Recalcul>> {
  const sortie = new Map<string, Recalcul>();
  if (ids.length === 0) return sortie;
  const { rows } = await db.query(
    'SELECT id::text AS id, technique_id, technique_name, tactic FROM case_mitre_techniques WHERE case_id = $1 AND id = ANY($2::uuid[])',
    [caseId, ids],
  );
  const lignes = parId(rows, ids);
  for (const id of ids) {
    const r = lignes.get(id);
    sortie.set(id, !r ? HORS : certifier('technique', {
      techniqueId: String(r.technique_id ?? ''),
      nom: String(r.technique_name ?? ''),
      tactique: String(r.tactic ?? ''),
    }));
  }
  return sortie;
}

async function lireCarnet(db: Base, caseId: string): Promise<ContenuCarnet> {
  const { rows } = await db.query(
    'SELECT octet_length(content) AS octets, CASE WHEN octet_length(content) <= $2 THEN content END AS content FROM case_notebooks WHERE case_id = $1',
    [caseId, CARNET_CONTENU_OCTETS_MAX],
  );
  const r = rows[0];
  if (!r) return { statut: 'absent' };
  const octets = r.octets !== undefined && r.octets !== null ? Number(r.octets) : Buffer.byteLength(String(r.content ?? ''), 'utf8');
  if (!Number.isFinite(octets) || octets > CARNET_CONTENU_OCTETS_MAX) return { statut: 'trop_gros' };
  return { statut: 'ok', contenu: normaliser(String(r.content ?? '')) };
}

function carnetRecalcul(lu: ContenuCarnet, fige: Fige | undefined): Recalcul {
  if (lu.statut === 'absent') return HORS;
  if (lu.statut === 'trop_gros') return TROP_GROS;
  if (!fige || !figeValide('carnet', fige)) return INVALIDE;
  const titre = normaliser(String(fige.titre));
  const texte = normaliser(String(fige.texte));
  if (titre === '' || texte === '' || !lu.contenu.includes(`${titre} ${texte}`)) return INVALIDE;
  return { statut: 'ok', fige };
}

async function recalculerLot(db: Base, caseId: string, entrees: Entree[]): Promise<Map<string, Recalcul>> {
  const sortie = new Map<string, Recalcul>();
  const lecture: Lecture = { memoCarnet: null };
  const ids = (type: TypeBloc): string[] => Array.from(new Set(entrees.filter((e) => e.type === type && typeof e.ref === 'string').map((e) => e.ref as string)));
  const evenements = entrees.filter((e) => e.type === 'evenement' && e.ref !== null && typeof e.ref === 'object').map((e) => e.ref as { id: string; d?: string });
  const [iocs, preuves, techniques, evts] = [
    await lotIoc(db, caseId, ids('ioc')),
    await lotPreuve(db, caseId, ids('preuve')),
    await lotTechnique(db, caseId, ids('technique')),
    evenements.length > 0 ? await lotEvenement(db, caseId, evenements) : new Map<string, Recalcul>(),
  ];
  for (const e of entrees) {
    const cle = cleDe(e);
    if (sortie.has(cle)) continue;
    let r: Recalcul = INVALIDE;
    if (e.type === 'ioc' && typeof e.ref === 'string') r = iocs.get(e.ref) ?? INVALIDE;
    else if (e.type === 'preuve' && typeof e.ref === 'string') r = preuves.get(e.ref) ?? INVALIDE;
    else if (e.type === 'technique' && typeof e.ref === 'string') r = techniques.get(e.ref) ?? INVALIDE;
    else if (e.type === 'evenement' && e.ref !== null && typeof e.ref === 'object') r = evts.get(JSON.stringify(e.ref)) ?? INVALIDE;
    else if (e.type === 'carnet' && (e.ref ?? null) === null) {
      if (!lecture.memoCarnet) lecture.memoCarnet = lireCarnet(db, caseId);
      r = carnetRecalcul(await lecture.memoCarnet, e.fige);
    }
    sortie.set(cle, r);
  }
  return sortie;
}

export async function recalculerFige(db: Base, caseId: string, type: TypeBloc, ref: RefBloc, figeDemande?: Fige): Promise<Recalcul> {
  const entree: Entree = { type, ref, fige: figeDemande };
  const lot = await recalculerLot(db, caseId, [entree]);
  return lot.get(cleDe(entree)) ?? INVALIDE;
}

function provenanceCarnetValide(b: BlocSource, acteur: ActeurBloc | undefined): boolean {
  if (!acteur) return false;
  return b.fige.auteur === acteur.auteur && typeof b.fige.date === 'string' && ecartValide(b.fige.date, acteur.maintenant, FENETRE_CARNET_MS);
}

function ecartValide(date: string, maintenant: number | undefined, fenetre: number): boolean {
  const ecart = Math.abs(Date.parse(date) - (maintenant ?? Date.now()));
  return Number.isFinite(ecart) && ecart <= fenetre;
}

export async function verifierBlocs(db: Base, caseId: string, blocs: BlocSource[], acteur: ActeurBloc): Promise<VerdictBlocs> {
  if (blocs.length > BLOCS_UPDATE_MAX) return { ok: false, raison: 'blocs' };
  for (const b of blocs) {
    if (!blocValide(b) || empreinteDe(b.fige) !== b.empreinte) return { ok: false, raison: 'bloc_fige_invalide' };
    if (!acteur || !ecartValide(b.figeLe, acteur.maintenant, FENETRE_FIGE_LE_MS)) return { ok: false, raison: 'bloc_fige_invalide' };
    if (b.type === 'carnet') {
      if (!provenanceCarnetValide(b, acteur)) return { ok: false, raison: 'bloc_fige_invalide' };
      if (!texteCarnetSuffisant(b.fige.texte)) return { ok: false, raison: 'bloc_fige_invalide' };
    }
  }
  if (blocs.length === 0) return { ok: true };
  const lot = await recalculerLot(db, caseId, blocs.map((b) => ({ type: b.type, ref: b.ref ?? null, fige: b.fige })));
  for (const b of blocs) {
    const recalcul = lot.get(cleDe(b)) ?? INVALIDE;
    if (recalcul.statut === 'trop_gros') return { ok: false, raison: 'carnet_volumineux' };
    if (recalcul.statut === 'hors_dossier') return { ok: false, raison: 'bloc_hors_dossier' };
    if (recalcul.statut === 'invalide') return { ok: false, raison: 'bloc_fige_invalide' };
    if (canonique(recalcul.fige) !== canonique(b.fige)) return { ok: false, raison: 'bloc_fige_invalide' };
  }
  return { ok: true };
}

export async function fraicheurBlocs(db: Base, caseId: string, blocs: BlocSource[]): Promise<StatutFraicheur[]> {
  if (blocs.length > BLOCS_DOC_MAX) throw new Error('blocs');
  const lot = await recalculerLot(db, caseId, blocs.map((b) => ({ type: b.type, ref: b.ref ?? null, fige: b.fige })));
  return blocs.map((b): StatutFraicheur => {
    const recalcul = lot.get(cleDe(b)) ?? INVALIDE;
    if (recalcul.statut === 'hors_dossier') return 'supprimee';
    if (recalcul.statut !== 'ok') return 'modifiee';
    return canonique(recalcul.fige) === canonique(b.fige) ? 'a_jour' : 'modifiee';
  });
}

export function fraicheurBlocsPool(pool: any, caseId: string, blocs: BlocSource[]): Promise<StatutFraicheur[]> {
  return lectureSeule(pool, DELAI_BLOCS, (client) => fraicheurBlocs(client, caseId, blocs));
}

export async function fraicheurParEmpreinte(db: Base, caseId: string, items: RefFraicheur[]): Promise<StatutFraicheur[]> {
  if (items.length > BLOCS_DOC_MAX) throw new Error('blocs');
  const lot = await recalculerLot(db, caseId, items.filter((it) => it.type !== 'carnet').map((it) => ({ type: it.type, ref: it.ref })));
  return items.map((it): StatutFraicheur => {
    if (it.type === 'carnet') return 'a_jour';
    const recalcul = lot.get(cleDe(it)) ?? INVALIDE;
    if (recalcul.statut === 'hors_dossier') return 'supprimee';
    if (recalcul.statut !== 'ok') return 'modifiee';
    return empreinteDe(recalcul.fige) === it.empreinte ? 'a_jour' : 'modifiee';
  });
}

export function fraicheurParEmpreintePool(pool: any, caseId: string, items: RefFraicheur[]): Promise<StatutFraicheur[]> {
  return lectureSeule(pool, DELAI_BLOCS, (client) => fraicheurParEmpreinte(client, caseId, items));
}
