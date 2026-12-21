export const TYPES_LIEN = ['evenement', 'preuve', 'ioc'] as const;
export type TypeLien = (typeof TYPES_LIEN)[number];

export type Ref = { t: TypeLien; id: string; v: string; d?: string; h?: string };

export const REFS_PAR_MARQUE_MAX = 5;
export const FORMATS_SOURCE_PAR_UPDATE_MAX = 50;
export const REFS_DOC_MAX = 1000;
export const NOUVEAUX_PAR_UPDATE_MAX = 200;

const ID_EVENEMENT_RE = /^[1-9]\d{0,18}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HEX16_RE = /^[0-9a-f]{16}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;

const objetSimple = (v: unknown): v is Record<string, unknown> => {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
};

export const estTypeLien = (v: unknown): v is TypeLien => typeof v === 'string' && (TYPES_LIEN as readonly string[]).includes(v);

export function refValide(r: unknown): r is Ref {
  if (!objetSimple(r)) return false;
  const { t, id, v } = r;
  if (!estTypeLien(t) || typeof id !== 'string' || typeof v !== 'string' || !HEX16_RE.test(v)) return false;
  if (t === 'evenement' ? !ID_EVENEMENT_RE.test(id) : !UUID_RE.test(id)) return false;
  for (const cle of Object.keys(r)) {
    if (cle === 't' || cle === 'id' || cle === 'v') continue;
    if (cle === 'd' && t === 'evenement') {
      if (typeof r.d !== 'string' || !HEX16_RE.test(r.d)) return false;
    } else if (cle === 'h' && t === 'preuve') {
      if (typeof r.h !== 'string' || !HEX64_RE.test(r.h)) return false;
    } else {
      return false;
    }
  }
  return true;
}

export function comparerRefs(a: { t: string; id: string }, b: { t: string; id: string }): number {
  if (a.t !== b.t) return a.t < b.t ? -1 : 1;
  if (a.id !== b.id) return a.id < b.id ? -1 : 1;
  return 0;
}

export function liensValides(valeur: unknown): boolean {
  if (!objetSimple(valeur)) return false;
  const cles = Object.keys(valeur);
  if (cles.length !== 1 || cles[0] !== 'refs') return false;
  const refs = valeur.refs;
  if (!Array.isArray(refs) || refs.length < 1 || refs.length > REFS_PAR_MARQUE_MAX) return false;
  for (let i = 0; i < refs.length; i += 1) {
    if (!refValide(refs[i])) return false;
    if (i > 0 && comparerRefs(refs[i - 1] as Ref, refs[i] as Ref) >= 0) return false;
  }
  return true;
}

export function copieRef(r: Ref): Ref {
  const copie: Ref = { t: r.t, id: r.id, v: r.v };
  if (r.t === 'evenement' && r.d !== undefined) copie.d = r.d;
  if (r.t === 'preuve' && r.h !== undefined) copie.h = r.h;
  return copie;
}

export function refsDe(valeur: unknown): Ref[] {
  if (!liensValides(valeur)) return [];
  return ((valeur as { refs: Ref[] }).refs).map(copieRef);
}
