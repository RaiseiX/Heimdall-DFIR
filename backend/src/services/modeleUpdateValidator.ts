import * as Y from 'yjs';
import { cleAutorisee, validerFeuille } from './modeleCarte';
import { createStructLocator, hasMalformedDeletes, storedStart } from './yjsStructLocator';

export type ResultatUpdate = { ok: true; cles: string[] } | { ok: false; raison: string };

export const RACINE_MODELE = 'modele';
export const ITEMS_MAX = 400;
export const CLES_UPDATE_MAX = 200;
export const CARTE_MAX = 1000;
const SAUTS_MAX = 1000;

interface Position { racine: string; sub: string | null }

export function validerUpdateModele(doc: Y.Doc, octets: Uint8Array, options: { assets: Set<string> }): ResultatUpdate {
  let structs: any[];
  let deletes: Map<number, { clock: number; len: number }[]>;
  try {
    const decoded = Y.decodeUpdate(octets);
    structs = decoded.structs as any[];
    deletes = (decoded.ds as any).clients;
  } catch {
    return { ok: false, raison: 'decodage' };
  }

  let total = 0;
  for (const s of structs) {
    if (!(s instanceof Y.Item) && !(s instanceof Y.GC)) return { ok: false, raison: 'struct' };
    total += s.length;
    if (total > ITEMS_MAX) return { ok: false, raison: 'items' };
  }

  const localiser = createStructLocator(doc, structs, octets);
  if (!localiser || hasMalformedDeletes(deletes)) return { ok: false, raison: 'structure' };

  const positions = new Map<any, Position | null>();

  const positionDe = (depart: any): Position | null => {
    const chaine: any[] = [];
    const vus = new Set<any>();
    let cur = depart;
    let base: Position | null = null;
    for (let sauts = 0; ; sauts += 1) {
      if (sauts > SAUTS_MAX) return null;
      if (positions.has(cur)) { base = positions.get(cur) ?? null; break; }
      if (!(cur instanceof Y.Item) || vus.has(cur)) return null;
      vus.add(cur);
      if (cur.parent instanceof Y.AbstractType) {
        const type: any = cur.parent;
        base = type._item ? null : { racine: Y.findRootTypeKey(type), sub: cur.parentSub ?? null };
        break;
      }
      chaine.push(cur);
      if (typeof cur.parent === 'string') {
        base = { racine: cur.parent, sub: cur.parentSub ?? null };
        break;
      }
      if (cur.parent !== null && cur.parent !== undefined) return null;
      const voisin = cur.origin || cur.rightOrigin;
      if (!voisin) return null;
      const suivant = localiser(voisin);
      if (!suivant) return null;
      cur = suivant;
    }
    for (const c of chaine) positions.set(c, base);
    return base;
  };

  const cles = new Set<string>();
  for (const s of structs) {
    if (s instanceof Y.GC) return { ok: false, raison: 'struct' };
    const contenu: any = s.content;
    const position = positionDe(s);
    if (!position) return { ok: false, raison: 'parent' };
    const stored = storedStart(doc, s);
    if (stored) {
      const current = positionDe(stored);
      if (current?.racine !== position.racine || current.sub !== position.sub) return { ok: false, raison: 'structure' };
    }
    if (position.racine !== RACINE_MODELE) return { ok: false, raison: 'racine' };
    if (position.sub === null) return { ok: false, raison: 'racine' };
    if (!cleAutorisee(position.sub)) return { ok: false, raison: 'cle' };
    if (contenu instanceof Y.ContentDeleted) continue;
    if (!(contenu instanceof Y.ContentAny)) return { ok: false, raison: 'contenu' };
    if (!Array.isArray(contenu.arr) || contenu.arr.length === 0) return { ok: false, raison: 'contenu' };
    cles.add(position.sub);
    if (cles.size > CLES_UPDATE_MAX) return { ok: false, raison: 'cles' };
    // Yjs groups successive values of one key when a client resends its missing edits.
    for (const valeur of contenu.arr) {
      if (valeur === undefined) return { ok: false, raison: 'contenu' };
      if (!validerFeuille(position.sub, valeur, options).ok) return { ok: false, raison: 'valeur' };
    }
  }

  const carte = doc.getMap(RACINE_MODELE);
  let nouvelles = 0;
  for (const cle of cles) if (!carte.has(cle)) nouvelles += 1;
  if (carte.size + nouvelles > CARTE_MAX) return { ok: false, raison: 'carte' };
  return { ok: true, cles: Array.from(cles).sort() };
}
