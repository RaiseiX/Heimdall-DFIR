import type { TypeMention } from './reportMentionsModele';
import type { Ref } from './reportLiensModele';
import type { BlocSource } from './reportBlocsModele';
import type { BlocAnalyse } from './reportAnalysesModele';
import type { CalloutTone } from './reportCallouts';
import { trouverIndicateurs, INVISIBLES_RE as INVISIBLES_NEUTRALISATION_RE } from './reportNeutralisation';

export type Span = {
  text: string;
  bold?: true;
  italic?: true;
  underline?: true;
  strike?: true;
  code?: true;
  superscript?: true;
  subscript?: true;
  highlight?: number;
  link?: string;
  ia?: string;
  suggestion?: 'ajout' | 'retrait';
  suggestionId?: string;
  mention?: { type: TypeMention; id: string; empreinte?: string };
  note?: string;
  neutralisation?: { valeur: string; raison: string };
  sources?: Ref[];
};

export type Nature = 'constat' | 'interpretation' | 'hypothese';
export type Confiance = 'faible' | 'moyenne' | 'elevee';

export const NATURES: readonly Nature[] = ['constat', 'interpretation', 'hypothese'];
export const CONFIANCES: readonly Confiance[] = ['faible', 'moyenne', 'elevee'];

export type Alignement = 'centre' | 'droite' | 'justifie';
export const ALIGNEMENTS: readonly Alignement[] = ['centre', 'droite', 'justifie'];
export const COULEURS_PALETTE = 12;

export interface LigneTableau { header: boolean; cells: Span[][]; fonds?: (number | null)[]; portees?: number[] }

export type Bloc =
  | { type: 'paragraph'; spans: Span[]; nature?: Nature; confiance?: Confiance; alignement?: Alignement }
  | { type: 'heading'; level: 1 | 2 | 3; spans: Span[]; alignement?: Alignement }
  | { type: 'pageBreak' }
  | { type: 'image'; sha256: string; largeur?: number | null; alignement?: 'gauche' | 'droite' | null; legende?: string | null }
  | { type: 'blocSource'; bloc: BlocSource }
  | { type: 'blocAnalyse'; analyse: BlocAnalyse }
  | { type: 'bulletList' | 'orderedList'; items: Bloc[][] }
  | { type: 'taskList'; items: { checked: boolean; blocs: Bloc[] }[] }
  | { type: 'blockquote'; blocs: Bloc[] }
  | { type: 'callout'; title: string; tone: CalloutTone; blocs: Bloc[] }
  | { type: 'codeBlock'; text: string }
  | { type: 'table'; rows: LigneTableau[]; largeurs?: number[]; legende?: string; tronque?: true }
  | { type: 'removedPassage' }
  | { type: 'tronque' };

export const PROFONDEUR_MAX = 8;
export const BLOCS_MAX = 2000;
export const COLONNES_MAX = 20;
export const LEGENDE_MAX = 300;
export const NOTE_MAX = 1000;
export const LIGNES_MAX = 500;
export const CARACTERES_MAX = 20000;
export const MODELE_MAX = 64;
export const ID_SUGGESTION_RE = /^[0-9a-f]{16}$/;
export const MARQUES = ['bold', 'italic', 'underline', 'strike', 'code'] as const;

export const INVISIBLES_RE = new RegExp('[\\u0000-\\u001F\\u007F-\\u009F\\u200B-\\u200F\\u202A-\\u202E\\u2066-\\u2069\\uFEFF]', 'g');
export const INVISIBLES_CODE_RE = new RegExp('[\\u0000-\\u0008\\u000B-\\u001F\\u007F-\\u009F\\u200B-\\u200F\\u202A-\\u202E\\u2066-\\u2069\\uFEFF]', 'g');
const INTERDITS_RE = new RegExp('[\\u0000-\\u0020\\u007f-\\u00a0\\u1680\\u180e\\u2000-\\u200f\\u2028-\\u202f\\u205f-\\u2064\\u3000\\ufeff]');
const ABSOLU_RE = /^https?:\/\/[^/\\]/i;

const EXCEPTION_VALEUR_MAX = 2048;
const EXCEPTION_RAISON_MIN = 3;
const EXCEPTION_RAISON_MAX = 300;
const EXCEPTION_RAISON_INTERDITS_RE = new RegExp('[\\u0000-\\u001F\\u007F-\\u009F]');
export const EXCEPTIONS_LUES_MAX = 200;
const VERDICTS_MEMO_MAX = 1000;
const verdictsExceptions = new Map<string, boolean>();

export function exceptionValideMemo(v: unknown): v is { valeur: string; raison: string } {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return false;
  const { valeur, raison } = v as { valeur?: unknown; raison?: unknown };
  if (typeof valeur !== 'string' || typeof raison !== 'string') return exceptionValide(v);
  const cle = valeur + '\u0000' + raison;
  const connu = verdictsExceptions.get(cle);
  const forme = Object.keys(v).length === 2 && Object.getPrototypeOf(v) === Object.prototype;
  if (connu !== undefined && forme) return connu;
  const verdict = exceptionValide(v);
  if (forme) {
    if (verdictsExceptions.size >= VERDICTS_MEMO_MAX) verdictsExceptions.clear();
    verdictsExceptions.set(cle, verdict);
  }
  return verdict;
}

export function exceptionValide(v: unknown): v is { valeur: string; raison: string } {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  if (proto !== Object.prototype && proto !== null) return false;
  const cles = Object.keys(v);
  if (cles.length !== 2 || !cles.includes('valeur') || !cles.includes('raison')) return false;
  const { valeur, raison } = v as { valeur: unknown; raison: unknown };
  if (typeof valeur !== 'string' || valeur.length < 1 || valeur.length > EXCEPTION_VALEUR_MAX) return false;
  if (INVISIBLES_NEUTRALISATION_RE.test(valeur) || EXCEPTION_RAISON_INTERDITS_RE.test(valeur)) return false;
  const trouves = trouverIndicateurs(valeur);
  if (trouves.length !== 1 || trouves[0].debut !== 0 || trouves[0].fin !== valeur.length) return false;
  if (typeof raison !== 'string') return false;
  if (raison !== raison.trim()) return false;
  if (raison.length < EXCEPTION_RAISON_MIN || raison.length > EXCEPTION_RAISON_MAX) return false;
  if (EXCEPTION_RAISON_INTERDITS_RE.test(raison) || INVISIBLES_NEUTRALISATION_RE.test(raison)) return false;
  return true;
}

export function FRAGMENT(cle: string): string {
  return 'riche:' + cle;
}

export function lienAutorise(href: string): boolean {
  if (typeof href !== 'string' || !href || INTERDITS_RE.test(href)) return false;
  if (ABSOLU_RE.test(href)) {
    try {
      const u = new URL(href);
      return u.protocol === 'http:' || u.protocol === 'https:';
    } catch {
      return false;
    }
  }
  if (href[0] === '/' && href[1] !== '/' && href[1] !== '\\') {
    try {
      const base = 'http://heimdall.invalid';
      const u = new URL(href, base);
      if (u.origin !== base) return false;
      const chemin = u.pathname + u.search + u.hash;
      return chemin[0] === '/' && chemin[1] !== '/' && chemin[1] !== '\\';
    } catch {
      return false;
    }
  }
  return false;
}

// Links already stored are still read with lienAutorise: refusing them would change the hash of archived versions.
export function isNewLinkAllowed(href: string): boolean {
  if (!lienAutorise(href)) return false;
  if (href[0] !== '/') return /^https:/i.test(href);
  return new URL(href, 'http://heimdall.invalid').pathname.startsWith('/cases/');
}
