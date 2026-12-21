import { TYPES_MENTION, TYPES_IOC, estTypeMention, estTypeIoc, assainirLibelle, mentionValide, EMPREINTE_RE, CHEMIN_OCTETS_MAX } from './reportMentionsModele';
import type { TypeMention } from './reportMentionsModele';
import { lireEtat, estPret, declencherChemins } from './reportMentionsChemins';

export const PLAFOND_VALEURS = 20000;
export const DELAI_RECHERCHE = '3s';
export const LIMITE_DEFAUT = 8;
export const LIMITE_MAX = 20;
export const CACHE_DOSSIERS_MAX = 50;
export const CACHE_TTL_MS = 60_000;

const Q_MIN = 2;
const Q_MIN_CHEMIN = 3;
const Q_MAX = 128;
const CURSEUR_MAX = 300;
const HEX_MIN = 8;
const CONTROLES_RE = new RegExp('[\\u0000-\\u001F\\u007F-\\u009F\\u200B-\\u200F\\u2028\\u2029\\u202A-\\u202E\\u2066-\\u2069\\uFEFF]');
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const HEX_RE = /^[0-9a-fA-F]+$/;

export class ErreurMentions extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message?: string) {
    super(message ?? code);
    this.status = status;
    this.code = code;
  }
}

export type Curseur = [number, string, string];

export type Parametres = { q: string; types: TypeMention[]; limite: number; curseur: Curseur | null };

export type Resultat = { type: TypeMention; id: string; libelle: string; empreinte?: string };

export type Reponse = { resultats: Resultat[]; curseur_suivant: string | null; partiel: TypeMention[]; indisponible: TypeMention[] };

function decoderCurseur(brut: string): Curseur {
  if (brut.length > CURSEUR_MAX || !BASE64URL_RE.test(brut)) throw new ErreurMentions(400, 'curseur');
  let valeur: unknown;
  try {
    valeur = JSON.parse(Buffer.from(brut, 'base64url').toString('utf8'));
  } catch {
    throw new ErreurMentions(400, 'curseur');
  }
  if (!Array.isArray(valeur) || valeur.length !== 3) throw new ErreurMentions(400, 'curseur');
  const [rang, cle, id] = valeur;
  if ((rang !== 0 && rang !== 1) || typeof cle !== 'string' || typeof id !== 'string') throw new ErreurMentions(400, 'curseur');
  if (cle.length > 600 || id.length > 600) throw new ErreurMentions(400, 'curseur');
  return [rang, cle, id];
}

function encoderCurseur(c: Curseur): string | null {
  const brut = Buffer.from(JSON.stringify(c), 'utf8').toString('base64url');
  return brut.length <= CURSEUR_MAX ? brut : null;
}

export function lireParametres(query: Record<string, unknown>): Parametres {
  const brut = query ? query.q : undefined;
  if (typeof brut !== 'string') throw new ErreurMentions(400, 'q');
  const q = brut.trim();
  if (q.length < Q_MIN || q.length > Q_MAX || CONTROLES_RE.test(q)) throw new ErreurMentions(400, 'q');

  let types: TypeMention[] = TYPES_MENTION.filter((t) => t !== 'chemin');
  let explicite = false;
  if (query.types !== undefined) {
    if (typeof query.types !== 'string') throw new ErreurMentions(400, 'types');
    const liste = query.types.split(',').map((t) => t.trim());
    if (liste.length === 0 || liste.some((t) => !estTypeMention(t))) throw new ErreurMentions(400, 'types');
    types = [...new Set(liste)] as TypeMention[];
    explicite = true;
    if (types.includes('chemin') && q.length < Q_MIN_CHEMIN) throw new ErreurMentions(400, 'q');
  }

  let limite = LIMITE_DEFAUT;
  if (query.limite !== undefined) {
    const texte = typeof query.limite === 'string' ? query.limite : '';
    if (!/^\d{1,3}$/.test(texte)) throw new ErreurMentions(400, 'limite');
    limite = Number(texte);
    if (limite < 1 || limite > LIMITE_MAX) throw new ErreurMentions(400, 'limite');
  }

  let curseur: Curseur | null = null;
  if (query.curseur !== undefined) {
    if (typeof query.curseur !== 'string') throw new ErreurMentions(400, 'curseur');
    if (!explicite || types.length !== 1) throw new ErreurMentions(400, 'curseur');
    curseur = decoderCurseur(query.curseur);
  }
  return { q, types, limite, curseur };
}

export async function lectureSeule<T>(pool: any, delai: string, fn: (client: any) => Promise<T>): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN READ ONLY');
    await client.query(`SET LOCAL statement_timeout = '${delai}'`);
    const resultat = await fn(client);
    await client.query('COMMIT');
    return resultat;
  } catch (err: any) {
    await client.query('ROLLBACK').catch(() => undefined);
    if (err && err.code === '57014') throw new ErreurMentions(503, 'delai');
    throw err;
  } finally {
    client.release();
  }
}

const echapper = (q: string): string => q.replace(/[\\%_]/g, '\\$&');

type Ligne = { rang: number; cle: string; id: string; resultat: Resultat };

const comparer = (a: { rang: number; cle: string; id: string }, b: { rang: number; cle: string; id: string }): number => {
  if (a.rang !== b.rang) return a.rang - b.rang;
  if (a.cle !== b.cle) return a.cle < b.cle ? -1 : 1;
  if (a.id !== b.id) return a.id < b.id ? -1 : 1;
  return 0;
};

async function chercherIoc(pool: any, caseId: string, p: Parametres, n: number): Promise<Ligne[]> {
  const types = p.types.filter(estTypeIoc);
  const contient = `%${echapper(p.q)}%`;
  const debut = `${echapper(p.q)}%`;
  const valeurs: unknown[] = [caseId, types, contient, debut];
  let curseur = '';
  if (p.curseur) {
    valeurs.push(p.curseur[0], p.curseur[1], p.curseur[2]);
    curseur = 'WHERE (t.rang, t.cle, t.id) > ($5, $6, $7)';
  }
  valeurs.push(n);
  const sql = `SELECT t.id, t.ioc_type, t.value, t.rang, t.cle FROM (
      SELECT i.id::text AS id, i.ioc_type::text AS ioc_type, i.value AS value,
             CASE WHEN i.value ILIKE $4 ESCAPE '\\' THEN 0 ELSE 1 END AS rang,
             lower(i.value) AS cle
        FROM iocs i
       WHERE i.case_id = $1 AND i.ioc_type::text = ANY($2::text[])
         AND i.value ILIKE $3 ESCAPE '\\'
         AND char_length(i.value) BETWEEN 1 AND 256
    ) t
    ${curseur}
    ORDER BY t.rang, t.cle, t.id
    LIMIT $${valeurs.length}`;
  const { rows } = await lectureSeule<{ rows: any[] }>(pool, DELAI_RECHERCHE, (c) => c.query(sql, valeurs));
  const sortie: Ligne[] = [];
  for (const r of rows) {
    const libelle = assainirLibelle(r.value);
    if (libelle !== r.value || !estTypeIoc(r.ioc_type)) continue;
    sortie.push({ rang: Number(r.rang), cle: r.cle, id: r.id, resultat: { type: r.ioc_type, id: r.id, libelle } });
  }
  return sortie;
}

async function chercherPreuves(pool: any, caseId: string, p: Parametres, n: number): Promise<Ligne[]> {
  const contient = `%${echapper(p.q)}%`;
  const debut = `${echapper(p.q)}%`;
  const avecEmpreinte = p.q.length >= HEX_MIN && HEX_RE.test(p.q);
  const valeurs: unknown[] = [caseId, contient, debut];
  let curseur = '';
  if (p.curseur) {
    valeurs.push(p.curseur[0], p.curseur[1], p.curseur[2]);
    curseur = 'WHERE (t.rang, t.cle, t.id) > ($4, $5, $6)';
  }
  valeurs.push(n);
  const libelle = "COALESCE(NULLIF(e.original_filename, ''), e.name)";
  const filtre = avecEmpreinte
    ? `(${libelle} ILIKE $2 ESCAPE '\\' OR e.hash_sha256 ILIKE $2 ESCAPE '\\')`
    : `${libelle} ILIKE $2 ESCAPE '\\'`;
  const debutCond = avecEmpreinte
    ? `(${libelle} ILIKE $3 ESCAPE '\\' OR e.hash_sha256 ILIKE $3 ESCAPE '\\')`
    : `${libelle} ILIKE $3 ESCAPE '\\'`;
  const sql = `SELECT t.id, t.libelle, t.hash_sha256, t.rang, t.cle FROM (
      SELECT e.id::text AS id, ${libelle} AS libelle, e.hash_sha256 AS hash_sha256,
             CASE WHEN ${debutCond} THEN 0 ELSE 1 END AS rang,
             lower(${libelle}) AS cle
        FROM evidence e
       WHERE e.case_id = $1 AND ${filtre}
    ) t
    ${curseur}
    ORDER BY t.rang, t.cle, t.id
    LIMIT $${valeurs.length}`;
  const { rows } = await lectureSeule<{ rows: any[] }>(pool, DELAI_RECHERCHE, (c) => c.query(sql, valeurs));
  const sortie: Ligne[] = [];
  for (const r of rows) {
    const nom = assainirLibelle(r.libelle);
    if (!nom) continue;
    const resultat: Resultat = { type: 'preuve', id: r.id, libelle: nom };
    const empreinte = typeof r.hash_sha256 === 'string' ? r.hash_sha256.toLowerCase() : null;
    if (empreinte && EMPREINTE_RE.test(empreinte)) resultat.empreinte = empreinte;
    sortie.push({ rang: Number(r.rang), cle: r.cle, id: r.id, resultat });
  }
  return sortie;
}

type ResultatChemins = { lignes: Ligne[]; indisponible: boolean; partiel: boolean };

async function chercherChemins(pool: any, caseId: string, p: Parametres, n: number): Promise<ResultatChemins> {
  const contient = `%${echapper(p.q)}%`;
  const debut = `${echapper(p.q)}%`;
  const valeurs: unknown[] = [caseId, contient, debut];
  let curseur = '';
  if (p.curseur) {
    valeurs.push(p.curseur[0], p.curseur[1], p.curseur[2]);
    curseur = 'WHERE (t.rang, t.cle COLLATE "C", t.path COLLATE "C") > ($4, $5, $6)';
  }
  valeurs.push(n);
  const sql = `SELECT t.path, t.cle, t.rang FROM (
      SELECT c.path AS path, c.path_lower AS cle,
             CASE WHEN c.path_lower LIKE lower($3::text) ESCAPE '\\' THEN 0 ELSE 1 END AS rang
        FROM case_mention_paths c
       WHERE c.case_id = $1 AND c.path_lower LIKE lower($2::text) ESCAPE '\\'
    ) t
    ${curseur}
    ORDER BY t.rang, t.cle COLLATE "C", t.path COLLATE "C"
    LIMIT $${valeurs.length}`;
  return lectureSeule<ResultatChemins>(pool, DELAI_RECHERCHE, async (c) => {
    const etat = await lireEtat(c, caseId);
    if (!estPret(etat)) return { lignes: [], indisponible: true, partiel: false };
    const { rows } = await c.query(sql, valeurs);
    const lignes: Ligne[] = [];
    for (const r of rows) {
      const libelle = assainirLibelle(r.path, CHEMIN_OCTETS_MAX);
      if (libelle !== r.path || !mentionValide({ type: 'chemin', id: r.path, libelle })) continue;
      lignes.push({ rang: Number(r.rang), cle: r.cle, id: r.path, resultat: { type: 'chemin', id: r.path, libelle } });
    }
    return { lignes, indisponible: false, partiel: etat.tronque === true };
  });
}

type Liste = { valeurs: string[]; partiel: boolean };
type EntreeCache = { expire: number; hote?: Promise<Liste>; compte?: Promise<Liste> };
const cache = new Map<string, EntreeCache>();

export function viderCacheMentions(): void {
  cache.clear();
}

const SQL_VALEURS: Record<'hote' | 'compte', string> = {
  hote: `WITH RECURSIVE h AS (
      (SELECT host_name AS v FROM collection_timeline WHERE case_id = $1 AND host_name IS NOT NULL ORDER BY host_name LIMIT 1)
      UNION ALL
      SELECT (SELECT host_name FROM collection_timeline WHERE case_id = $1 AND host_name IS NOT NULL AND host_name > h.v ORDER BY host_name LIMIT 1)
        FROM h WHERE h.v IS NOT NULL
    )
    SELECT v AS valeur FROM h WHERE v IS NOT NULL LIMIT $2`,
  compte: `WITH RECURSIVE u AS (
      (SELECT user_name AS v FROM collection_timeline WHERE case_id = $1 AND user_name IS NOT NULL ORDER BY user_name LIMIT 1)
      UNION ALL
      SELECT (SELECT user_name FROM collection_timeline WHERE case_id = $1 AND user_name IS NOT NULL AND user_name > u.v ORDER BY user_name LIMIT 1)
        FROM u WHERE u.v IS NOT NULL
    )
    SELECT v AS valeur FROM u WHERE v IS NOT NULL LIMIT $2`,
};

async function chargerValeurs(pool: any, caseId: string, type: 'hote' | 'compte'): Promise<Liste> {
  const { rows } = await lectureSeule<{ rows: any[] }>(pool, DELAI_RECHERCHE, (c) => c.query(SQL_VALEURS[type], [caseId, PLAFOND_VALEURS + 1]));
  const partiel = rows.length > PLAFOND_VALEURS;
  const valeurs: string[] = [];
  for (const r of rows.slice(0, PLAFOND_VALEURS)) {
    if (typeof r.valeur === 'string' && mentionValide({ type, id: r.valeur, libelle: r.valeur })) valeurs.push(r.valeur);
  }
  return { valeurs, partiel };
}

export function valeursDuDossier(pool: any, caseId: string, type: 'hote' | 'compte'): Promise<Liste> {
  const maintenant = Date.now();
  let entree = cache.get(caseId);
  if (entree && entree.expire <= maintenant) {
    cache.delete(caseId);
    entree = undefined;
  }
  if (entree) {
    cache.delete(caseId);
    cache.set(caseId, entree);
  } else {
    entree = { expire: maintenant + CACHE_TTL_MS };
    cache.set(caseId, entree);
    while (cache.size > CACHE_DOSSIERS_MAX) cache.delete(cache.keys().next().value as string);
  }
  let promesse = entree[type];
  if (!promesse) {
    promesse = chargerValeurs(pool, caseId, type);
    entree[type] = promesse;
    const courante = entree;
    promesse.catch(() => {
      if (courante[type] === promesse) delete courante[type];
    });
  }
  return promesse;
}

async function chercherValeurs(pool: any, caseId: string, type: 'hote' | 'compte', p: Parametres): Promise<{ lignes: Ligne[]; partiel: boolean }> {
  const liste = await valeursDuDossier(pool, caseId, type);
  const q = p.q.toLowerCase();
  const lignes: Ligne[] = [];
  for (const valeur of liste.valeurs) {
    const bas = valeur.toLowerCase();
    if (!bas.includes(q)) continue;
    lignes.push({ rang: bas.startsWith(q) ? 0 : 1, cle: bas, id: valeur, resultat: { type, id: valeur, libelle: valeur } });
  }
  return { lignes, partiel: liste.partiel };
}

const apres = (l: Ligne, c: Curseur): boolean => comparer(l, { rang: c[0], cle: c[1], id: c[2] }) > 0;

export type OptionsRecherche = { declencher?: (caseId: string) => Promise<unknown> };

export async function rechercherMentions(pool: any, caseId: string, p: Parametres, options: OptionsRecherche = {}): Promise<Reponse> {
  const mono = p.types.length === 1;
  const n = mono ? p.limite + 1 : p.limite;
  const lignes: Ligne[] = [];
  const partiel: TypeMention[] = [];
  const indisponible: TypeMention[] = [];
  let reussis = 0;
  let premiere: unknown = null;

  const essayer = async (types: TypeMention[], travail: () => Promise<void>) => {
    try {
      await travail();
      reussis += 1;
    } catch (err: any) {
      if (err instanceof ErreurMentions) throw err;
      if (premiere === null) premiere = err;
      indisponible.push(...types);
    }
  };

  for (const type of p.types.filter((t) => t === 'hote' || t === 'compte') as ('hote' | 'compte')[]) {
    await essayer([type], async () => {
      const r = await chercherValeurs(pool, caseId, type, p);
      if (r.partiel) partiel.push(type);
      let candidates = r.lignes;
      if (p.curseur) candidates = candidates.filter((l) => apres(l, p.curseur as Curseur));
      candidates.sort(comparer);
      lignes.push(...candidates.slice(0, n));
    });
  }
  const typesIoc = p.types.filter(estTypeIoc);
  if (typesIoc.length > 0) {
    await essayer(typesIoc, async () => {
      lignes.push(...(await chercherIoc(pool, caseId, p, n)));
    });
  }
  if (p.types.includes('preuve')) {
    await essayer(['preuve'], async () => {
      lignes.push(...(await chercherPreuves(pool, caseId, p, n)));
    });
  }
  if (p.types.includes('chemin')) {
    const declencher = options.declencher ?? ((id: string) => declencherChemins(pool, id));
    Promise.resolve().then(() => declencher(caseId)).catch(() => undefined);
    await essayer(['chemin'], async () => {
      const r = await chercherChemins(pool, caseId, p, n);
      if (r.indisponible) {
        indisponible.push('chemin');
        return;
      }
      if (r.partiel) partiel.push('chemin');
      lignes.push(...r.lignes);
    });
  }
  if (reussis === 0 && premiere !== null) throw premiere;

  lignes.sort(comparer);
  const gardees = lignes.slice(0, p.limite);
  let curseurSuivant: string | null = null;
  if (mono && lignes.length > p.limite) {
    const derniere = gardees[gardees.length - 1];
    curseurSuivant = encoderCurseur([derniere.rang, derniere.cle, derniere.id]);
  }
  return { resultats: gardees.map((l) => l.resultat), curseur_suivant: curseurSuivant, partiel, indisponible };
}
