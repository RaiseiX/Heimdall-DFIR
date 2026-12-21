import { ErreurMentions, lectureSeule, valeursDuDossier } from './reportMentionsRecherche';
import { lireEtat, estPret } from './reportMentionsChemins';
import { assainirLibelle } from './reportMentionsModele';

export const TERMES_MAX = 100;
export const FICHIERS_MAX = 20;
export const VALEUR_MAX = 256;
export const HOTES_COMPTES_MAX = 50;
export const BUDGET_COMPARAISONS = 200000;
export const DELAI_TERMES = '4s';
export const DELAI_TERMES_MS = 4000;
export const NOM_FICHIER_MIN = 3;
export const SEUIL_SIMILARITE = '0.6';

export type TypeTerme = 'hote' | 'compte' | 'fichier';
export type Terme = { type: TypeTerme; valeur: string };
export type ResultatTerme = { type: TypeTerme; valeur: string; present: boolean; suggestion?: string; partiel?: boolean; indisponible?: boolean };

const CONTROLES_RE = new RegExp('[\\u0000-\\u001F\\u007F-\\u009F\\u200B-\\u200F\\u2028\\u2029\\u202A-\\u202E\\u2066-\\u2069\\uFEFF]');
const SEPARATEURS_RE = /[-_. \\]/g;

export function validerTermes(corps: unknown): Terme[] {
  if (!Array.isArray(corps) || corps.length < 1 || corps.length > TERMES_MAX) throw new ErreurMentions(400, 'termes');
  let fichiers = 0;
  let hotesComptes = 0;
  const vus = new Set<string>();
  const sortie: Terme[] = [];
  for (const t of corps) {
    if (t === null || typeof t !== 'object' || Array.isArray(t)) throw new ErreurMentions(400, 'termes');
    const cles = Object.keys(t);
    if (cles.length !== 2 || !cles.includes('type') || !cles.includes('valeur')) throw new ErreurMentions(400, 'termes');
    const { type, valeur } = t as Record<string, unknown>;
    if (type !== 'hote' && type !== 'compte' && type !== 'fichier') throw new ErreurMentions(400, 'termes');
    if (typeof valeur !== 'string' || valeur.length < 1 || valeur.length > VALEUR_MAX || CONTROLES_RE.test(valeur)) throw new ErreurMentions(400, 'termes');
    const cle = `${type}:${valeur.toLowerCase()}`;
    if (vus.has(cle)) continue;
    vus.add(cle);
    if (type === 'fichier') fichiers += 1;
    else hotesComptes += 1;
    sortie.push({ type, valeur });
  }
  if (fichiers > FICHIERS_MAX || hotesComptes > HOTES_COMPTES_MAX) throw new ErreurMentions(400, 'termes');
  return sortie;
}

export function distanceBornee(a: string, b: string, borne: number): number | null {
  const n = a.length;
  const m = b.length;
  if (Math.abs(n - m) > borne) return null;
  let avant: number[] = new Array(m + 1).fill(0);
  let prec: number[] = new Array(m + 1).fill(0);
  for (let j = 0; j <= m; j++) prec[j] = j;
  for (let i = 1; i <= n; i++) {
    const courant: number[] = new Array(m + 1).fill(0);
    courant[0] = i;
    let minimum = courant[0];
    for (let j = 1; j <= m; j++) {
      const cout = a[i - 1] === b[j - 1] ? 0 : 1;
      let v = Math.min(prec[j] + 1, courant[j - 1] + 1, prec[j - 1] + cout);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) v = Math.min(v, avant[j - 2] + 1);
      courant[j] = v;
      if (v < minimum) minimum = v;
    }
    if (minimum > borne) return null;
    avant = prec;
    prec = courant;
  }
  return prec[m] <= borne ? prec[m] : null;
}

const cleNormalisee = (v: string): string => v.toUpperCase().replace(SEPARATEURS_RE, '');

type Index = { exact: Set<string>; parCle: Map<string, Set<string>>; valeurs: string[]; hauts: string[] };
type Budget = { restant: number };
type Liste = { valeurs: string[]; partiel: boolean };

const indexes = new WeakMap<object, Index>();

function indexer(valeurs: string[]): Index {
  const exact = new Set<string>();
  const parCle = new Map<string, Set<string>>();
  const hauts: string[] = [];
  for (const v of valeurs) {
    exact.add(v.toLowerCase());
    hauts.push(v.toUpperCase());
    const cle = cleNormalisee(v);
    if (cle === '') continue;
    let ensemble = parCle.get(cle);
    if (!ensemble) {
      ensemble = new Set();
      parCle.set(cle, ensemble);
    }
    ensemble.add(v);
  }
  return { exact, parCle, valeurs, hauts };
}

function indexDe(liste: Liste): Index {
  let index = indexes.get(liste);
  if (!index) {
    index = indexer(liste.valeurs);
    indexes.set(liste, index);
  }
  return index;
}

function suggerer(index: Index, terme: string, budget: Budget): { suggestion?: string; partiel?: boolean } {
  const cle = cleNormalisee(terme);
  if (cle !== '') {
    const memes = index.parCle.get(cle);
    if (memes) return memes.size === 1 ? { suggestion: [...memes][0] } : {};
  }
  if (budget.restant <= 0) return { partiel: true };
  const haut = terme.toUpperCase();
  const borne = terme.length > 10 ? 2 : 1;
  let meilleure = borne + 1;
  let candidats = new Set<string>();
  for (let i = 0; i < index.valeurs.length; i++) {
    const v = index.valeurs[i];
    if (Math.abs(v.length - terme.length) > borne) continue;
    if (budget.restant <= 0) return { partiel: true };
    budget.restant -= 1;
    const d = distanceBornee(haut, index.hauts[i], borne);
    if (d === null) continue;
    if (d < meilleure) {
      meilleure = d;
      candidats = new Set([v]);
    } else if (d === meilleure) {
      candidats.add(v);
    }
  }
  return candidats.size === 1 ? { suggestion: [...candidats][0] } : {};
}

const echapper = (q: string): string => q.replace(/[\\%_]/g, '\\$&');
const nomDeBase = (chemin: string): string => chemin.split(/[\\/]/).pop() ?? '';

export type OptionsTermes = { budget?: number; maintenant?: () => number };

async function verifierFichiers(pool: any, caseId: string, termes: Terme[], depasse: () => boolean): Promise<Map<string, ResultatTerme>> {
  const sortie = new Map<string, ResultatTerme>();
  const aVerifier: Terme[] = [];
  for (const t of termes) {
    if (nomDeBase(t.valeur).length < NOM_FICHIER_MIN) sortie.set(t.valeur, { type: 'fichier', valeur: t.valeur, present: false, indisponible: true });
    else aVerifier.push(t);
  }
  if (aVerifier.length === 0) return sortie;
  await lectureSeule<void>(pool, DELAI_TERMES, async (c) => {
    const etat = await lireEtat(c, caseId);
    if (!estPret(etat)) {
      for (const t of aVerifier) sortie.set(t.valeur, { type: 'fichier', valeur: t.valeur, present: false, indisponible: true });
      return;
    }
    await c.query(`SET LOCAL pg_trgm.word_similarity_threshold = ${SEUIL_SIMILARITE}`);
    for (const t of aVerifier) {
      if (depasse()) {
        sortie.set(t.valeur, { type: 'fichier', valeur: t.valeur, present: false, partiel: true });
        continue;
      }
      const bas = echapper(t.valeur.toLowerCase());
      const exact = await c.query(
        `SELECT count(*)::int AS n FROM case_mention_paths WHERE case_id = $1 AND (path_lower LIKE $2 ESCAPE '\\' OR path_lower LIKE $3 ESCAPE '\\')`,
        [caseId, `%/${bas}`, `%\\\\${bas}`],
      );
      if (exact.rows.length > 0 && Number(exact.rows[0].n) > 0) {
        sortie.set(t.valeur, { type: 'fichier', valeur: t.valeur, present: true });
        continue;
      }
      if (etat.tronque === true || depasse()) {
        sortie.set(t.valeur, { type: 'fichier', valeur: t.valeur, present: false, partiel: true });
        continue;
      }
      const proche = await c.query(
        `SELECT path FROM case_mention_paths WHERE case_id = $1 AND $2::text <% path_lower ORDER BY word_similarity($2::text, path_lower) DESC LIMIT 1`,
        [caseId, t.valeur.toLowerCase()],
      );
      const r: ResultatTerme = { type: 'fichier', valeur: t.valeur, present: false };
      const base = proche.rows.length > 0 ? nomDeBase(String(proche.rows[0].path)) : '';
      if (base !== '' && base.toLowerCase() !== t.valeur.toLowerCase() && assainirLibelle(base) === base) r.suggestion = base;
      sortie.set(t.valeur, r);
    }
  });
  return sortie;
}

export async function verifierTermes(pool: any, caseId: string, termes: Terme[], options: OptionsTermes = {}): Promise<{ resultats: ResultatTerme[] }> {
  const horloge = options.maintenant ?? Date.now;
  const echeance = horloge() + DELAI_TERMES_MS;
  const depasse = (): boolean => horloge() > echeance;
  const budget: Budget = { restant: options.budget ?? BUDGET_COMPARAISONS };
  const listes = new Map<'hote' | 'compte', { index: Index; partiel: boolean }>();
  for (const type of ['hote', 'compte'] as const) {
    if (!termes.some((t) => t.type === type)) continue;
    const liste = await valeursDuDossier(pool, caseId, type);
    listes.set(type, { index: indexDe(liste), partiel: liste.partiel });
  }
  const fichiers = await verifierFichiers(pool, caseId, termes.filter((t) => t.type === 'fichier'), depasse);
  const resultats: ResultatTerme[] = termes.map((t) => {
    if (t.type === 'fichier') return fichiers.get(t.valeur) as ResultatTerme;
    const { index, partiel } = listes.get(t.type) as { index: Index; partiel: boolean };
    if (index.exact.has(t.valeur.toLowerCase())) return { type: t.type, valeur: t.valeur, present: true };
    if (partiel || depasse()) return { type: t.type, valeur: t.valeur, present: false, partiel: true };
    const s = suggerer(index, t.valeur, budget);
    if (s.partiel) return { type: t.type, valeur: t.valeur, present: false, partiel: true };
    const r: ResultatTerme = { type: t.type, valeur: t.valeur, present: false };
    if (s.suggestion !== undefined) r.suggestion = s.suggestion;
    return r;
  });
  return { resultats };
}
