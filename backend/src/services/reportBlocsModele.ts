import * as crypto from 'crypto';

export const TYPES_BLOC = ['ioc', 'preuve', 'evenement', 'technique', 'carnet'] as const;
export type TypeBloc = (typeof TYPES_BLOC)[number];

export type RefBloc = string | { id: string; d?: string } | null;
export type Fige = Record<string, string | number | boolean | null>;
export type BlocSource = { type: TypeBloc; ref: RefBloc; fige: Fige; empreinte: string; figeLe: string };

export const BLOCS_DOC_MAX = 500;
export const BLOCS_UPDATE_MAX = 50;
export const CARNET_TEXTE_OCTETS_MAX = 8192;
export const TITRE_MAX = 200;
export const FENETRE_CARNET_MS = 5 * 60 * 1000;

const COURT_MAX = 200;
const MOYEN_MAX = 1024;
const LONG_MAX = 8192;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ID_EVENEMENT_RE = /^[1-9]\d{0,18}$/;
const HEX16_RE = /^[0-9a-f]{16}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const ISO_MS_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const ISO_S_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const PIECE_MAX = 1_000_000;
const SUBSTITUTS_ISOLES_RE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;
const CLES_BLOC = ['type', 'ref', 'fige', 'empreinte', 'figeLe'];

const objetSimple = (v: unknown): v is Record<string, unknown> => {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
};

export const estTypeBloc = (v: unknown): v is TypeBloc => typeof v === 'string' && (TYPES_BLOC as readonly string[]).includes(v);

const texte = (min: number, max: number) => (v: unknown): boolean => typeof v === 'string' && v.length >= min && v.length <= max;
const texteOuNul = (max: number) => (v: unknown): boolean => v === null || texte(0, max)(v);

export const dateIsoMs = (v: unknown): boolean => typeof v === 'string' && ISO_MS_RE.test(v) && Number.isFinite(Date.parse(v)) && new Date(v).toISOString() === v;
const dateIsoMsOuNulle = (v: unknown): boolean => v === null || dateIsoMs(v);
export const dateIsoSecondes = (v: unknown): boolean =>
  typeof v === 'string' && ISO_S_RE.test(v) && Number.isFinite(Date.parse(v)) && new Date(v).toISOString() === v.replace('Z', '.000Z');

const REGLES_FIGE: Record<TypeBloc, Record<string, (v: unknown) => boolean>> = {
  ioc: {
    valeur: texte(1, LONG_MAX),
    type: texte(1, 32),
    malveillant: (v) => v === null || typeof v === 'boolean',
  },
  preuve: {
    nom: texte(1, MOYEN_MAX),
    sha256: (v) => typeof v === 'string' && HEX64_RE.test(v),
    verseeLe: dateIsoMs,
    piece: (v) => v === null || (typeof v === 'number' && Number.isInteger(v) && v >= 1 && v <= PIECE_MAX),
  },
  evenement: {
    horodatage: dateIsoMsOuNulle,
    hote: texteOuNul(MOYEN_MAX),
    utilisateur: texteOuNul(MOYEN_MAX),
    description: texteOuNul(LONG_MAX),
    chemin: texteOuNul(LONG_MAX),
    source: texteOuNul(MOYEN_MAX),
  },
  technique: {
    techniqueId: texte(1, 20),
    nom: texte(1, COURT_MAX),
    tactique: texte(1, 60),
  },
  carnet: {
    titre: texte(1, TITRE_MAX),
    texte: (v) => typeof v === 'string' && v.length >= 1 && Buffer.byteLength(v, 'utf8') <= CARNET_TEXTE_OCTETS_MAX,
    auteur: texteOuNul(COURT_MAX),
    date: dateIsoMsOuNulle,
  },
};

export function figeValide(type: unknown, fige: unknown): fige is Fige {
  if (!estTypeBloc(type) || !objetSimple(fige)) return false;
  const regles = REGLES_FIGE[type];
  const cles = Object.keys(fige);
  const attendues = Object.keys(regles);
  if (cles.length !== attendues.length) return false;
  for (const cle of attendues) {
    if (!Object.prototype.hasOwnProperty.call(fige, cle) || !regles[cle](fige[cle])) return false;
  }
  return true;
}

export function refBlocValide(type: unknown, ref: unknown): ref is RefBloc {
  if (type === 'carnet') return ref === null;
  if (type === 'ioc' || type === 'preuve' || type === 'technique') return typeof ref === 'string' && UUID_RE.test(ref);
  if (type !== 'evenement' || !objetSimple(ref)) return false;
  if (typeof ref.id !== 'string' || !ID_EVENEMENT_RE.test(ref.id)) return false;
  for (const cle of Object.keys(ref)) {
    if (cle === 'id') continue;
    if (cle === 'd' && typeof ref.d === 'string' && HEX16_RE.test(ref.d)) continue;
    return false;
  }
  return true;
}

function trier(valeur: unknown): unknown {
  if (Array.isArray(valeur)) return valeur.map(trier);
  if (valeur !== null && typeof valeur === 'object') {
    const sortie: Record<string, unknown> = {};
    for (const cle of Object.keys(valeur as object).sort()) sortie[cle] = trier((valeur as Record<string, unknown>)[cle]);
    return sortie;
  }
  return valeur;
}

export function canonique(fige: unknown): string {
  return JSON.stringify(trier(fige));
}

export function empreinteDe(fige: unknown): string {
  return crypto.createHash('sha256').update(canonique(fige), 'utf8').digest('hex');
}

export function blocValide(attrs: unknown): attrs is BlocSource {
  if (!objetSimple(attrs)) return false;
  const refAbsente = attrs.type === 'carnet' && !Object.prototype.hasOwnProperty.call(attrs, 'ref');
  const cles = Object.keys(attrs);
  if (refAbsente) {
    if (cles.length !== CLES_BLOC.length - 1 || !CLES_BLOC.every((c) => c === 'ref' || cles.includes(c))) return false;
  } else if (cles.length !== CLES_BLOC.length || !CLES_BLOC.every((c) => cles.includes(c))) return false;
  const ref = refAbsente ? null : attrs.ref;
  if (!estTypeBloc(attrs.type) || !refBlocValide(attrs.type, ref) || !figeValide(attrs.type, attrs.fige)) return false;
  return typeof attrs.empreinte === 'string' && HEX64_RE.test(attrs.empreinte) && dateIsoSecondes(attrs.figeLe);
}

export function construireBloc(type: TypeBloc, ref: RefBloc, fige: Fige, figeLe: string): BlocSource {
  return { type, ref, fige, empreinte: empreinteDe(fige), figeLe };
}

export function copieBloc(b: BlocSource): BlocSource {
  const ref = b.ref !== null && b.ref !== undefined && typeof b.ref === 'object' ? { ...b.ref } : b.ref ?? null;
  return { type: b.type, ref, fige: { ...b.fige }, empreinte: b.empreinte, figeLe: b.figeLe };
}

export function identiteActeur(user: { id?: unknown; username?: unknown; full_name?: unknown } | null | undefined): string {
  const net = (v: unknown): string => (typeof v === 'string' ? v.replace(SUBSTITUTS_ISOLES_RE, '').trim() : '');
  const brut = net(user?.full_name) || net(user?.username) || net(String(user?.id ?? ''));
  return Array.from(brut).slice(0, COURT_MAX).join('');
}
