export const TYPES_MENTION = ['hote', 'compte', 'preuve', 'ip', 'domain', 'url', 'hash_md5', 'hash_sha1', 'hash_sha256', 'chemin'] as const;
export const TYPES_IOC = ['ip', 'domain', 'url', 'hash_md5', 'hash_sha1', 'hash_sha256'] as const;

export type TypeMention = (typeof TYPES_MENTION)[number];
export type TypeIoc = (typeof TYPES_IOC)[number];

export type Mention = { type: TypeMention; id: string; libelle: string; empreinte?: string };

export const LONGUEUR_MAX = 256;
export const CHEMIN_OCTETS_MAX = 2000;
export const UUID_MIN_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export const EMPREINTE_RE = /^[0-9a-f]{64}$/;

const INVISIBLES_SOURCE = '[\\u0000-\\u001F\\u007F-\\u009F\\u200B-\\u200F\\u202A-\\u202E\\u2066-\\u2069\\uFEFF]';
const INVISIBLE_RE = new RegExp(INVISIBLES_SOURCE);
const INVISIBLES_GLOBAL_RE = new RegExp(INVISIBLES_SOURCE, 'g');
const TYPES = new Set<string>(TYPES_MENTION);
const IOC = new Set<string>(TYPES_IOC);
const CLES = new Set(['type', 'id', 'libelle', 'empreinte']);

export const estTypeMention = (v: unknown): v is TypeMention => typeof v === 'string' && TYPES.has(v);
export const estTypeIoc = (v: unknown): v is TypeIoc => typeof v === 'string' && IOC.has(v);

export function assainirLibelle(valeur: unknown, max: number = LONGUEUR_MAX): string {
  const propre = String(valeur).replace(INVISIBLES_GLOBAL_RE, '');
  return propre.length > max ? `${propre.slice(0, max - 1)}…` : propre;
}

const texteValide = (v: unknown): v is string =>
  typeof v === 'string' && v.length >= 1 && v.length <= LONGUEUR_MAX && !INVISIBLE_RE.test(v);

const cheminValide = (v: unknown): v is string =>
  typeof v === 'string' && v.length >= 1 && v.length <= CHEMIN_OCTETS_MAX && Buffer.byteLength(v, 'utf8') <= CHEMIN_OCTETS_MAX && !INVISIBLE_RE.test(v) && v === v.trim();

export function mentionValide(m: unknown): m is Mention {
  if (m === null || typeof m !== 'object' || Array.isArray(m)) return false;
  const proto = Object.getPrototypeOf(m);
  if (proto !== Object.prototype && proto !== null) return false;
  const o = m as Record<string, unknown>;
  for (const cle of Object.keys(o)) if (!CLES.has(cle)) return false;
  if (!estTypeMention(o.type)) return false;
  if (o.type === 'chemin') {
    return cheminValide(o.id) && o.libelle === o.id && o.empreinte === undefined;
  }
  if (!texteValide(o.id) || !texteValide(o.libelle)) return false;
  if (o.type === 'hote' || o.type === 'compte') {
    if (o.id !== (o.id as string).trim()) return false;
    if (o.libelle !== o.id) return false;
  } else if (!UUID_MIN_RE.test(o.id as string)) {
    return false;
  }
  if (o.empreinte !== undefined) {
    if (o.type !== 'preuve') return false;
    if (typeof o.empreinte !== 'string' || !EMPREINTE_RE.test(o.empreinte)) return false;
  }
  return true;
}

export function copieMention(m: Mention): Mention {
  const sortie: Mention = { type: m.type, id: m.id, libelle: m.libelle };
  if (m.empreinte !== undefined) sortie.empreinte = m.empreinte;
  return sortie;
}
