import { lectureSeule } from './reportMentionsRecherche';
import { horodatageIso } from './reportLiensVersion';
import { caseTechniquesQuery, techniquesFromHunts, TACTIC_LABEL } from './attackTechniques';
import {
  ANALYSES_DOC_MAX, ANALYSES_UPDATE_MAX, RELEVES_DOSSIER_MAX, MATRICES_UTILISATEUR_MAX, RELEVE_OCTETS_MAX, FENETRE_RELEVE_MS,
  CONSTATS_MAX, LIGNES_ATTACK_MAX, LIGNES_CHRONOLOGIE_MAX, FORMULE, MENTION_EVALUATION, NIVEAUX,
  bandeDe, blocAnalyseValide, contenuValide, empreinteContenu, estTypeAnalyse, libelleConstatValide,
} from './reportAnalysesModele';
import type { BlocAnalyse, TypeAnalyse } from './reportAnalysesModele';

type Base = { query: (sql: string, params?: unknown[]) => Promise<{ rows: any[] }> };

export const DELAI_ANALYSES = '3s';
export const DELAI_GLOBAL_MS = 8000;

export class ErreurAnalyse extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message?: string) {
    super(message ?? code);
    this.status = status;
    this.code = code;
  }
}

export type ActeurAnalyse = { auteur: string };
export type Releve = { instantane: string; empreinte: string; releveLe: string; contenu: Record<string, unknown> };
export type InstantaneLu = { instantane: string; type: TypeAnalyse; empreinte: string; creeLe: string; contenu: Record<string, unknown> };
export type VerdictAnalyses = { ok: true } | { ok: false; raison: 'analyses' | 'analyse_invalide' };

const TECHNIQUE_RE = /^T\d{4}(\.\d{3})?$/;
const TEXTE_COURT = 200;
const TEXTE_LONG = 2000;
const NIVEAUX_SYNONYMES: Record<string, string> = {
  info: 'informational', informational: 'informational', low: 'low', med: 'medium', medium: 'medium', high: 'high', crit: 'critical', critical: 'critical',
};
const LOT_PREFIXE_VERROU = 'rinst:';

const invalide = (): ErreurAnalyse => new ErreurAnalyse(400, 'entree_invalide');
const objetSimple = (v: unknown): v is Record<string, unknown> => {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
};

function nettoyer(valeur: unknown, max: number): string | null {
  if (valeur === null || valeur === undefined) return null;
  let s = String(valeur).replace(/\u0000/g, '');
  if (s.length > max) s = s.slice(0, max);
  return s.replace(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, '');
}

const entierPositif = (v: unknown): number => {
  const n = Number(v);
  return Number.isFinite(n) && n >= 0 ? Math.trunc(n) : 0;
};

const SURROGATE_ISOLE_RE = /[\uD800-\uDFFF]/gu;
const auteurNettoye = (v: unknown): string => Array.from(String(v ?? '').replace(SURROGATE_ISOLE_RE, '')).slice(0, TEXTE_COURT).join('');

function matrice(entree: unknown, acteur: ActeurAnalyse): Record<string, unknown> {
  if (!objetSimple(entree) || Object.keys(entree).length !== 1 || !Array.isArray(entree.constats)) throw invalide();
  if (entree.constats.length < 1 || entree.constats.length > CONSTATS_MAX) throw invalide();
  const constats = entree.constats.map((c: unknown) => {
    if (!objetSimple(c)) throw invalide();
    for (const cle of Object.keys(c)) if (!['libelle', 'gravite', 'impact', 'score', 'bande'].includes(cle)) throw invalide();
    const libelle = typeof c.libelle === 'string' ? c.libelle.trim() : '';
    const { gravite, impact } = c;
    const note = (v: unknown): v is number => typeof v === 'number' && Number.isInteger(v) && v >= 1 && v <= 5;
    if (!libelleConstatValide(libelle) || !note(gravite) || !note(impact)) throw invalide();
    const score = gravite * impact;
    return { libelle, gravite, impact, score, bande: bandeDe(score) };
  });
  return { auteur: auteurNettoye(acteur.auteur), formule: FORMULE, mention: MENTION_EVALUATION, constats };
}

function tactiqueNormalisee(brut: unknown): string {
  const slug = String(brut ?? '').trim().toLowerCase().replace(/[\s_]+/g, '-');
  return Object.prototype.hasOwnProperty.call(TACTIC_LABEL, slug) ? TACTIC_LABEL[slug] : 'Autre';
}

async function attack(db: Base, caseId: string): Promise<Record<string, unknown>> {
  const limite = LIGNES_ATTACK_MAX + 1;
  let tronque = false;
  const confirmees = await db.query(
    `SELECT t.technique_id, t.technique_name, t.tactic,
            (SELECT COUNT(*)::int FROM timeline_bookmarks b WHERE b.case_id = t.case_id AND b.mitre_technique = t.technique_id) AS evenements
       FROM case_mitre_techniques t
      WHERE t.case_id = $1
      ORDER BY t.technique_id, t.id
      LIMIT ${limite}`,
    [caseId],
  );
  if (confirmees.rows.length > LIGNES_ATTACK_MAX) tronque = true;
  const etiquettes = await db.query(
    `SELECT artifact_type::text AS artefact, upper(mitre_technique_id) AS technique_id, COUNT(*)::int AS nombre
       FROM collection_timeline
      WHERE case_id = $1 AND mitre_technique_id IS NOT NULL AND artifact_type <> 'hayabusa'
      GROUP BY 1, 2
      ORDER BY nombre DESC, 1, 2
      LIMIT ${limite}`,
    [caseId],
  );
  const hayabusa = await db.query(
    `SELECT upper(mitre_technique_id) AS technique_id, COUNT(*)::int AS nombre
       FROM collection_timeline
      WHERE case_id = $1 AND mitre_technique_id IS NOT NULL AND artifact_type = 'hayabusa'
      GROUP BY 1
      ORDER BY nombre DESC, 1
      LIMIT ${limite}`,
    [caseId],
  );
  const requeteSigma = caseTechniquesQuery(caseId);
  const sigma = await db.query(requeteSigma.text, requeteSigma.values as unknown[]);
  if (etiquettes.rows.length > LIGNES_ATTACK_MAX || hayabusa.rows.length > LIGNES_ATTACK_MAX) tronque = true;

  const detections: Record<string, unknown>[] = [];
  for (const r of etiquettes.rows) {
    const id = String(r.technique_id ?? '');
    if (TECHNIQUE_RE.test(id)) detections.push({ origine: 'etiquette', source: nettoyer(r.artefact, 64), techniqueId: id, nombre: entierPositif(r.nombre) });
  }
  for (const r of hayabusa.rows) {
    const id = String(r.technique_id ?? '');
    if (TECHNIQUE_RE.test(id)) detections.push({ origine: 'hayabusa', source: null, techniqueId: id, nombre: entierPositif(r.nombre) });
  }
  const reglesSigma = new Map<string, Set<string>>();
  for (const n of techniquesFromHunts(sigma.rows)) {
    if (!TECHNIQUE_RE.test(n.technique_id)) continue;
    const regles = reglesSigma.get(n.technique_id) ?? new Set<string>();
    for (const regle of n.rules) regles.add(regle);
    reglesSigma.set(n.technique_id, regles);
  }
  const parTechnique = [...reglesSigma].sort((a, b) => b[1].size - a[1].size || (a[0] < b[0] ? -1 : 1));
  for (const [techniqueId, regles] of parTechnique) detections.push({ origine: 'sigma', source: null, techniqueId, nombre: regles.size });
  if (detections.length > LIGNES_ATTACK_MAX) tronque = true;

  return {
    confirmees: confirmees.rows.slice(0, LIGNES_ATTACK_MAX).map((r) => ({
      techniqueId: String(r.technique_id ?? '').slice(0, 20),
      nom: nettoyer(r.technique_name, TEXTE_COURT) ?? '',
      tactique: tactiqueNormalisee(r.tactic),
      evenements: entierPositif(r.evenements),
    })),
    detections: detections.slice(0, LIGNES_ATTACK_MAX),
    tronque,
  };
}

async function chronologie(db: Base, caseId: string): Promise<Record<string, unknown>> {
  const { rows } = await db.query(
    `WITH refs AS MATERIALIZED (
       SELECT DISTINCT substr(artifact_ref, 5)::bigint AS id
         FROM timeline_bookmarks
        WHERE case_id = $1 AND artifact_ref ~ '^evt:[1-9][0-9]{0,17}$'
     ), ev AS (
       SELECT ct.id, ct.timestamp, ct.host_name, ct.user_name, left(ct.description, ${TEXTE_LONG}) AS description, ct.source
         FROM collection_timeline ct JOIN refs r ON r.id = ct.id
        WHERE ct.case_id = $1
     )
     SELECT id::text AS id, timestamp, host_name, user_name, description, source, COUNT(*) OVER ()::int AS total
       FROM ev
      ORDER BY timestamp IS NULL, timestamp, id
      LIMIT ${LIGNES_CHRONOLOGIE_MAX}`,
    [caseId],
  );
  const lignes = rows.map((r, i) => ({
    cle: horodatageIso(r.timestamp),
    ordre: i,
    ligne: {
      horodatage: horodatageIso(r.timestamp),
      hote: nettoyer(r.host_name, TEXTE_COURT),
      utilisateur: nettoyer(r.user_name, TEXTE_COURT),
      description: nettoyer(r.description, TEXTE_LONG),
      source: nettoyer(r.source, TEXTE_COURT),
    },
  }));
  lignes.sort((a, b) => {
    if (a.cle === null && b.cle === null) return a.ordre - b.ordre;
    if (a.cle === null) return 1;
    if (b.cle === null) return -1;
    return a.cle < b.cle ? -1 : a.cle > b.cle ? 1 : a.ordre - b.ordre;
  });
  const total = rows.length > 0 ? entierPositif(rows[0].total) : 0;
  return { total: Math.max(total, lignes.length), affichees: lignes.length, lignes: lignes.map((l) => l.ligne) };
}

function serieNiveaux(rows: any[]): { niveau: string; nombre: number }[] {
  const comptes = new Map<string, number>(NIVEAUX.map((n) => [n, 0]));
  for (const r of rows) {
    const brut = typeof r.niveau === 'string' ? r.niveau.trim().toLowerCase() : '';
    const niveau = NIVEAUX_SYNONYMES[brut] ?? 'inconnu';
    comptes.set(niveau, (comptes.get(niveau) ?? 0) + entierPositif(r.nombre));
  }
  return NIVEAUX.map((niveau) => ({ niveau, nombre: comptes.get(niveau) ?? 0 }));
}

async function graphique(db: Base, caseId: string): Promise<Record<string, unknown>> {
  const sigma = await db.query(
    `SELECT lower(sr.level) AS niveau, COUNT(DISTINCT r.rule_id)::int AS nombre
       FROM sigma_hunt_results r JOIN sigma_rules sr ON sr.id = r.rule_id
      WHERE r.case_id = $1 AND r.match_count > 0
      GROUP BY 1`,
    [caseId],
  );
  const hayabusa = await db.query(
    `SELECT lower(substring(description from '^\\[([A-Za-z]+)\\]')) AS niveau, COUNT(*)::int AS nombre
       FROM collection_timeline
      WHERE case_id = $1 AND artifact_type = 'hayabusa'
      GROUP BY 1`,
    [caseId],
  );
  const iocs = await db.query(
    `SELECT LEAST(10, GREATEST(0, COALESCE(severity, 0)))::int AS gravite, COUNT(*)::int AS nombre
       FROM iocs
      WHERE case_id = $1
      GROUP BY 1`,
    [caseId],
  );
  const histogramme = Array.from({ length: 11 }, (_, gravite) => ({ gravite, nombre: 0 }));
  for (const r of iocs.rows) {
    const g = Number(r.gravite);
    if (Number.isInteger(g) && g >= 0 && g <= 10) histogramme[g].nombre += entierPositif(r.nombre);
  }
  return { niveaux: { sigma: serieNiveaux(sigma.rows), hayabusa: serieNiveaux(hayabusa.rows) }, ioc: { histogramme } };
}

export async function calculerContenu(db: Base, caseId: string, type: unknown, entree: unknown, acteur: ActeurAnalyse): Promise<Record<string, unknown>> {
  if (!estTypeAnalyse(type)) throw invalide();
  if (type === 'matrice_risque') return matrice(entree, acteur);
  if (entree !== undefined) throw invalide();
  if (type === 'attack') return attack(db, caseId);
  if (type === 'chronologie') return chronologie(db, caseId);
  return graphique(db, caseId);
}

async function ecriture<T>(pool: any, fn: (client: any) => Promise<T>): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query(`SET LOCAL statement_timeout = '${DELAI_ANALYSES}'`);
    const resultat = await fn(client);
    await client.query('COMMIT');
    return resultat;
  } catch (err: any) {
    await client.query('ROLLBACK').catch(() => undefined);
    if (err && err.code === '57014') throw new ErreurAnalyse(503, 'delai');
    throw err;
  } finally {
    client.release();
  }
}

const secondes = (d: Date): string => d.toISOString().replace(/\.\d{3}Z$/, 'Z');

const enCours = new Set<string>();

function dateCreation(valeur: unknown): Date {
  const d = valeur instanceof Date ? valeur : new Date(valeur as string);
  if (Number.isNaN(d.getTime())) throw new ErreurAnalyse(500, 'insertion');
  return d;
}

export async function releverEtStocker(
  pool: any, caseId: string, userId: string, type: unknown, entree: unknown, acteur: ActeurAnalyse, options: { delaiMs?: number } = {},
): Promise<Releve> {
  if (!estTypeAnalyse(type)) throw invalide();
  const cle = `${String(userId)}\u0000${String(caseId).toLowerCase()}`;
  if (enCours.has(cle)) throw new ErreurAnalyse(429, 'releve_en_cours');
  enCours.add(cle);
  const delai = typeof options?.delaiMs === 'number' && options.delaiMs > 0 ? options.delaiMs : DELAI_GLOBAL_MS;
  const echeance = Date.now() + delai;
  const travail = releverInterne(pool, caseId, userId, type, entree, acteur, echeance).finally(() => { enCours.delete(cle); });
  travail.catch(() => undefined);
  let minuteur: ReturnType<typeof setTimeout> | undefined;
  const limite = new Promise<never>((_, rejeter) => {
    minuteur = setTimeout(() => rejeter(new ErreurAnalyse(503, 'delai')), delai);
  });
  try {
    return await Promise.race([travail, limite]);
  } finally {
    if (minuteur) clearTimeout(minuteur);
  }
}

async function releverInterne(
  pool: any, caseId: string, userId: string, type: TypeAnalyse, entree: unknown, acteur: ActeurAnalyse, echeance: number,
): Promise<Releve> {
  const verifierEcheance = (): void => {
    if (Date.now() > echeance) throw new ErreurAnalyse(503, 'delai');
  };
  const calcule = type === 'matrice_risque'
    ? await calculerContenu({ query: async () => ({ rows: [] }) }, caseId, type, entree, acteur)
    : await lectureSeule(pool, DELAI_ANALYSES, (client) => calculerContenu(client, caseId, type, entree, acteur));
  verifierEcheance();
  if (!contenuValide(type, calcule)) throw new ErreurAnalyse(500, 'contenu_invalide');
  const resultat = await ecriture(pool, async (client) => {
    await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', [`${LOT_PREFIXE_VERROU}${caseId}`]);
    const mesurer = async (c: Record<string, unknown>): Promise<{ texte: string; octets: number }> => {
      verifierEcheance();
      const texte = JSON.stringify(c);
      const taille = await client.query('SELECT octet_length($1::jsonb::text) AS octets', [texte]);
      const octets = Number(taille.rows[0]?.octets);
      if (!Number.isInteger(octets) || octets < 1) throw new ErreurAnalyse(500, 'contenu_invalide');
      return { texte, octets };
    };
    let contenu = calcule;
    let mesure = await mesurer(contenu);
    if (mesure.octets > RELEVE_OCTETS_MAX) {
      if (type !== 'chronologie') throw new ErreurAnalyse(413, 'releve_trop_volumineux');
      const complet = calcule as { total: number; lignes: unknown[] };
      const coupe = (n: number): Record<string, unknown> => ({ total: complet.total, affichees: n, lignes: complet.lignes.slice(0, n) });
      let bas = 0;
      let haut = complet.lignes.length - 1;
      let retenu: { contenu: Record<string, unknown>; mesure: { texte: string; octets: number } } | null = null;
      while (bas <= haut) {
        const milieu = (bas + haut) >> 1;
        const candidat = coupe(milieu);
        const m = await mesurer(candidat);
        if (m.octets <= RELEVE_OCTETS_MAX) {
          retenu = { contenu: candidat, mesure: m };
          bas = milieu + 1;
        } else {
          haut = milieu - 1;
        }
      }
      if (!retenu) throw new ErreurAnalyse(413, 'releve_trop_volumineux');
      contenu = retenu.contenu;
      mesure = retenu.mesure;
      if (!contenuValide(type, contenu)) throw new ErreurAnalyse(500, 'contenu_invalide');
    }
    const empreinte = empreinteContenu(contenu);
    const existant = await client.query('SELECT id::text AS id, cree_le FROM report_instantanes WHERE case_id = $1 AND empreinte = $2', [caseId, empreinte]);
    if (existant.rows.length > 0) {
      return { instantane: String(existant.rows[0].id), empreinte, contenu, creeLe: dateCreation(existant.rows[0].cree_le) };
    }
    const compte = await client.query(
      `SELECT COUNT(*) FILTER (WHERE type = 'matrice_risque' AND cree_par = $2)::int AS matrices, COUNT(*)::int AS n FROM report_instantanes WHERE case_id = $1`,
      [caseId, userId],
    );
    if (Number(compte.rows[0]?.n ?? 0) >= RELEVES_DOSSIER_MAX) throw new ErreurAnalyse(409, 'releves_max');
    if (type === 'matrice_risque' && Number(compte.rows[0]?.matrices ?? 0) >= MATRICES_UTILISATEUR_MAX) throw new ErreurAnalyse(409, 'matrices_max');
    verifierEcheance();
    const insere = await client.query(
      `INSERT INTO report_instantanes (case_id, type, contenu, empreinte, octets, cree_par)
       VALUES ($1, $2, $3::jsonb, $4, $5, $6)
       RETURNING id::text AS id, cree_le`,
      [caseId, type, mesure.texte, empreinte, mesure.octets, userId],
    );
    if (insere.rows.length === 0) throw new ErreurAnalyse(500, 'insertion');
    return { instantane: String(insere.rows[0].id), empreinte, contenu, creeLe: dateCreation(insere.rows[0].cree_le) };
  });
  const { instantane, empreinte, contenu, creeLe } = resultat;
  return { instantane, empreinte, releveLe: secondes(creeLe), contenu };
}

export async function lireInstantane(pool: any, caseId: string, id: string): Promise<InstantaneLu | null> {
  const { rows } = await lectureSeule<{ rows: any[] }>(pool, DELAI_ANALYSES, (client) => client.query(
    'SELECT id::text AS id, type, contenu, empreinte, cree_le FROM report_instantanes WHERE case_id = $1 AND id = $2::uuid',
    [caseId, id],
  ));
  const r = rows[0];
  if (!r) return null;
  if (!estTypeAnalyse(r.type) || empreinteContenu(r.contenu) !== r.empreinte || !contenuValide(r.type, r.contenu)) {
    throw new ErreurAnalyse(500, 'integrite');
  }
  const creeLe = new Date(r.cree_le);
  return { instantane: String(r.id), type: r.type, empreinte: r.empreinte, creeLe: Number.isNaN(creeLe.getTime()) ? '' : secondes(creeLe), contenu: r.contenu };
}

const refuse = (raison: 'analyses' | 'analyse_invalide'): VerdictAnalyses => ({ ok: false, raison });

export async function verifierAnalyses(db: Base, caseId: string, blocs: BlocAnalyse[]): Promise<VerdictAnalyses> {
  if (blocs.length > ANALYSES_UPDATE_MAX) return refuse('analyses');
  if (blocs.length === 0) return { ok: true };
  for (const b of blocs) {
    if (!blocAnalyseValide(b)) return refuse('analyse_invalide');
  }
  const ids = Array.from(new Set(blocs.map((b) => b.instantane)));
  const { rows } = await db.query(
    'SELECT id::text AS id, type, empreinte, cree_le FROM report_instantanes WHERE case_id = $1 AND id = ANY($2::uuid[])',
    [caseId, ids],
  );
  const lignes = new Map<string, { type: string; empreinte: string; creeLe: number }>(
    rows.map((r) => [String(r.id), { type: r.type, empreinte: String(r.empreinte).trim(), creeLe: r.cree_le === undefined || r.cree_le === null ? NaN : new Date(r.cree_le).getTime() }]),
  );
  for (const b of blocs) {
    const l = lignes.get(b.instantane);
    if (!l || l.type !== b.type || l.empreinte !== b.empreinte) return refuse('analyse_invalide');
    const ecart = Math.abs(Date.parse(b.releveLe) - l.creeLe);
    if (!Number.isFinite(ecart) || ecart > FENETRE_RELEVE_MS) return refuse('analyse_invalide');
  }
  return { ok: true };
}

const echec = (): Error => new Error("Analyse figée invalide ou introuvable à l'export");

export async function resoudreAnalysesPourPdf<T extends Record<string, any[]>>(pool: any, caseId: string, blocs: T): Promise<T> {
  const estAnalyse = (b: any): boolean => !!b && typeof b === 'object' && b.type === 'blocAnalyse';
  const entrees = Object.entries(blocs);
  // Analyses are only allowed at the root or directly inside a callout.
  const flatten = (liste: any[]): any[] => liste.flatMap((b) => (b?.type === 'callout' && Array.isArray(b.blocs) ? b.blocs : [b]));
  if (!entrees.some(([, liste]) => Array.isArray(liste) && flatten(liste).some(estAnalyse))) return blocs;
  const analyses: any[] = [];
  for (const [, liste] of entrees) if (Array.isArray(liste)) for (const b of flatten(liste)) if (estAnalyse(b)) analyses.push(b);
  if (analyses.length > ANALYSES_DOC_MAX) throw echec();
  for (const b of analyses) if (!blocAnalyseValide(b.analyse)) throw echec();
  const ids = Array.from(new Set(analyses.map((b) => b.analyse.instantane as string)));
  const { rows } = await lectureSeule<{ rows: any[] }>(pool, DELAI_ANALYSES, (client) => client.query(
    'SELECT id::text AS id, type, contenu, empreinte FROM report_instantanes WHERE case_id = $1 AND id = ANY($2::uuid[])',
    [caseId, ids],
  ));
  const lignes = new Map<string, any>(rows.map((r) => [String(r.id), r]));
  const sortie: Record<string, any[]> = {};
  for (const [nom, liste] of entrees) {
    if (!Array.isArray(liste)) {
      sortie[nom] = liste;
      continue;
    }
    const resolve = (b: any): any => {
      if (b?.type === 'callout' && Array.isArray(b.blocs)) return { ...b, blocs: b.blocs.map(resolve) };
      if (!estAnalyse(b)) return b;
      const a: BlocAnalyse = b.analyse;
      const r = lignes.get(a.instantane);
      if (!r || r.type !== a.type || String(r.empreinte).trim() !== a.empreinte) throw echec();
      if (empreinteContenu(r.contenu) !== a.empreinte || !contenuValide(a.type, r.contenu)) throw echec();
      return { type: 'blocAnalyse', analyse: { type: a.type, instantane: a.instantane, empreinte: a.empreinte, releveLe: a.releveLe, contenu: r.contenu } };
    };
    sortie[nom] = liste.map(resolve);
  }
  return sortie as T;
}
