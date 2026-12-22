import { dateIsoMs, dateIsoSecondes, empreinteDe } from './reportBlocsModele';
import { TACTIC_LABEL } from './attackTechniques';

export const TYPES_ANALYSE = ['matrice_risque', 'attack', 'chronologie', 'graphique'] as const;
export type TypeAnalyse = (typeof TYPES_ANALYSE)[number];

export type BlocAnalyse = { type: TypeAnalyse; instantane: string; empreinte: string; releveLe: string };

export const ANALYSES_DOC_MAX = 50;
export const ANALYSES_UPDATE_MAX = 50;
export const RELEVES_DOSSIER_MAX = 2000;
export const MATRICES_UTILISATEUR_MAX = 200;
export const RELEVE_OCTETS_MAX = 65536;
export const FENETRE_RELEVE_MS = 120_000;
export const CONSTATS_MAX = 50;
export const LIBELLE_MAX = 200;
export const LIGNES_CHRONOLOGIE_MAX = 500;
export const LIGNES_ATTACK_MAX = 500;

export const FORMULE = 'score = gravité × impact';
export const MENTION_EVALUATION = 'évaluation analyste, non mesurée';
export const BANDES = ['faible', 'modéré', 'élevé', 'critique'] as const;
export const NIVEAUX = ['informational', 'low', 'medium', 'high', 'critical', 'inconnu'] as const;
export const TACTIQUES = [...Object.values(TACTIC_LABEL), 'Autre'];
export const ORIGINES = ['etiquette', 'sigma', 'hayabusa'] as const;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const TECHNIQUE_RE = /^T\d{4}(\.\d{3})?$/;
const CLES_BLOC = ['type', 'instantane', 'empreinte', 'releveLe'];
const CONTROLES_RE = new RegExp(
  '[\\u0000-\\u001F\\u007F-\\u009F\\u00AD\\u034F\\u061C\\u115F\\u1160\\u17B4\\u17B5\\u180B-\\u180E\\u200B-\\u200F\\u2028-\\u202E\\u2060-\\u206F\\u3164\\uFEFF\\uFFA0\\uFFF9-\\uFFFC\\uD800-\\uDFFF\\u{E0000}-\\u{E007F}]',
  'u',
);
const SURROGATE_ISOLE_RE = /[\uD800-\uDFFF]/u;
const NOMBRE_MAX = 2_000_000_000;

type Regle = (v: unknown) => boolean;

const objetSimple = (v: unknown): v is Record<string, unknown> => {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
};

export const estTypeAnalyse = (v: unknown): v is TypeAnalyse => typeof v === 'string' && (TYPES_ANALYSE as readonly string[]).includes(v);

type Bornes = (min: number, max: number) => Regle;
const texteBorne: Bornes = (min, max) => (v) => typeof v === 'string' && v.length >= min && v.length <= max;
const auteurBorne: Regle = (v) => typeof v === 'string' && !SURROGATE_ISOLE_RE.test(v) && Array.from(v).length <= 200;
const auteurStructure: Regle = (v) => typeof v === 'string';
const texteStructure: Bornes = (min) => (v) => typeof v === 'string' && v.length >= min;
const entier = (min: number, max: number): Regle => (v) => typeof v === 'number' && Number.isInteger(v) && v >= min && v <= max;
const parmi = (valeurs: readonly string[]): Regle => (v) => typeof v === 'string' && valeurs.includes(v);
const exact = (attendu: unknown): Regle => (v) => v === attendu;
const liste = (item: Regle, min: number, max: number): Regle => (v) => Array.isArray(v) && v.length >= min && v.length <= max && v.every(item);
const objet = (regles: Record<string, Regle>): Regle => (v) => {
  if (!objetSimple(v)) return false;
  const cles = Object.keys(v);
  const attendues = Object.keys(regles);
  if (cles.length !== attendues.length) return false;
  return attendues.every((cle) => Object.prototype.hasOwnProperty.call(v, cle) && regles[cle](v[cle]));
};

export function bandeDe(score: number): (typeof BANDES)[number] {
  if (score <= 4) return 'faible';
  if (score <= 9) return 'modéré';
  if (score <= 16) return 'élevé';
  return 'critique';
}

const libelleStructure = (v: unknown): v is string =>
  typeof v === 'string' && v.length >= 1 && v.trim() === v && !CONTROLES_RE.test(v);

export const libelleConstatValide = (v: unknown): v is string => libelleStructure(v) && v.length <= LIBELLE_MAX;

const constat = (libelle: Regle): Regle => (v) => {
  if (!objet({ libelle, gravite: entier(1, 5), impact: entier(1, 5), score: entier(1, 25), bande: parmi(BANDES) })(v)) return false;
  const c = v as { gravite: number; impact: number; score: number; bande: string };
  return c.score === c.gravite * c.impact && c.bande === bandeDe(c.score);
};

const niveauxSerie: Regle = (v) =>
  Array.isArray(v) && v.length === NIVEAUX.length && v.every((l, i) => objet({ niveau: exact(NIVEAUX[i]), nombre: entier(0, NOMBRE_MAX) })(l));

const histogramme: Regle = (v) =>
  Array.isArray(v) && v.length === 11 && v.every((l, i) => objet({ gravite: exact(i), nombre: entier(0, NOMBRE_MAX) })(l));

function construireRegles(texte: Bornes, libelle: Regle, auteur: Regle): Record<TypeAnalyse, Regle> {
  const texteOuNul = (max: number): Regle => (v) => v === null || texte(0, max)(v);
  return {
    matrice_risque: objet({
      auteur,
      formule: exact(FORMULE),
      mention: exact(MENTION_EVALUATION),
      constats: liste(constat(libelle), 1, CONSTATS_MAX),
    }),
    attack: objet({
      confirmees: liste(objet({ techniqueId: texte(1, 20), nom: texte(0, 200), tactique: parmi(TACTIQUES), evenements: entier(0, NOMBRE_MAX) }), 0, LIGNES_ATTACK_MAX),
      detections: liste(
        objet({ origine: parmi(ORIGINES), source: texteOuNul(64), techniqueId: (v) => typeof v === 'string' && TECHNIQUE_RE.test(v), nombre: entier(0, NOMBRE_MAX) }),
        0,
        LIGNES_ATTACK_MAX,
      ),
      tronque: (v) => typeof v === 'boolean',
    }),
    chronologie: (v) => {
      const forme = objet({
        total: entier(0, NOMBRE_MAX),
        affichees: entier(0, LIGNES_CHRONOLOGIE_MAX),
        lignes: liste(
          objet({ horodatage: (h) => h === null || dateIsoMs(h), hote: texteOuNul(200), utilisateur: texteOuNul(200), description: texteOuNul(2000), source: texteOuNul(200) }),
          0,
          LIGNES_CHRONOLOGIE_MAX,
        ),
      });
      if (!forme(v)) return false;
      const c = v as { total: number; affichees: number; lignes: unknown[] };
      return c.affichees === c.lignes.length && c.total >= c.affichees;
    },
    graphique: objet({
      niveaux: objet({ sigma: niveauxSerie, hayabusa: niveauxSerie }),
      ioc: objet({ histogramme }),
    }),
  };
}

const REGLES_CONTENU = construireRegles(texteBorne, libelleConstatValide, auteurBorne);
const REGLES_STRUCTURE = construireRegles(texteStructure, libelleStructure, auteurStructure);

export function contenuValide(type: unknown, contenu: unknown): boolean {
  return estTypeAnalyse(type) && REGLES_CONTENU[type](contenu);
}

export function contenuStructureValide(type: unknown, contenu: unknown): boolean {
  return estTypeAnalyse(type) && REGLES_STRUCTURE[type](contenu);
}

export function empreinteContenu(contenu: unknown): string {
  return empreinteDe(contenu);
}

export function blocAnalyseValide(attrs: unknown): attrs is BlocAnalyse {
  if (!objetSimple(attrs)) return false;
  const cles = Object.keys(attrs);
  if (cles.length !== CLES_BLOC.length || !CLES_BLOC.every((c) => cles.includes(c))) return false;
  return estTypeAnalyse(attrs.type)
    && typeof attrs.instantane === 'string' && UUID_RE.test(attrs.instantane)
    && typeof attrs.empreinte === 'string' && HEX64_RE.test(attrs.empreinte)
    && dateSecondesSure(attrs.releveLe);
}

function dateSecondesSure(v: unknown): boolean {
  try {
    return dateIsoSecondes(v);
  } catch {
    return false;
  }
}

export function copieBlocAnalyse(b: BlocAnalyse): BlocAnalyse {
  return { type: b.type, instantane: b.instantane, empreinte: b.empreinte, releveLe: b.releveLe };
}

export const uuidValide = (v: unknown): v is string => typeof v === 'string' && UUID_RE.test(v);
