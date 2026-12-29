import * as Y from 'yjs';
import {
  ALL_SECTION_KEYS, CALLOUT_NODE, EXTRA_KEYS, SECTION_ORDER_META, SECTION_TITLE_PREFIX, movedSections, orderSections, readSectionOrder, sectionTitleKey,
} from './reportCustomSections';
import { CLES_SECTIONS } from './reportDraftMigration';
import { FRAGMENT } from './reportRichText';

export type NatureUpdate =
  | 'suppression'
  | 'mise_en_forme'
  | 'validation_ia'
  | 'marque_ia'
  | 'collage'
  | 'ecriture'
  | 'mixte'
  | 'relecture';

export type ResumeUpdate = {
  nature: NatureUpdate;
  sections: string[];
  carAjoutes: number;
  carSupprimes: number;
  carSuggeres?: number;
  clientIds: number[];
  validations: Record<string, number>;
};

const SEUIL_COLLAGE = 20;
const RACINE_RELECTURE = 'relecture_ignorees';
const META_RELECTURE = 'relecture_langue';

interface Run { client: number; clock: number; len: number; ia: string; autres: string; }

const EXAMEN_MAX = 20000;
const MARQUE_PORTEE_MAX = 5000;

function collecterRuns(noeud: any, sortie: Run[]): void {
  if (noeud instanceof Y.XmlText) {
    let ia = '';
    let autres = '[]';
    const attrs: Record<string, any> = {};
    const recalculer = () => {
      const { ia: marqueIa, ...reste } = attrs;
      ia = marqueIa === undefined || marqueIa === null ? '' : JSON.stringify(marqueIa);
      autres = JSON.stringify(Object.keys(reste).sort().map((k) => [k, reste[k]]));
    };
    for (let item = (noeud as any)._start; item; item = item.right) {
      if (item.deleted) continue;
      const contenu = item.content;
      if (contenu instanceof Y.ContentFormat) {
        if (contenu.value === null) delete attrs[contenu.key];
        else attrs[contenu.key] = contenu.value;
        recalculer();
      } else if (contenu instanceof Y.ContentString) {
        sortie.push({ client: item.id.client, clock: item.id.clock, len: contenu.str.length, ia, autres });
      }
    }
  } else if (noeud instanceof Y.XmlElement || noeud instanceof Y.XmlFragment) {
    for (const enfant of noeud.toArray()) collecterRuns(enfant, sortie);
  }
}

function marqueSuggestionDe(item: any): any {
  let pas = 0;
  for (let courant = item.left; courant && pas < MARQUE_PORTEE_MAX; courant = courant.left, pas += 1) {
    if (courant.deleted) continue;
    const contenu = courant.content;
    if (contenu instanceof Y.ContentFormat && (contenu as any).key === 'suggestion') return (contenu as any).value;
  }
  return null;
}

function ajoutDe(item: any, auteur: string): boolean {
  if (auteur === '') return false;
  const marque = marqueSuggestionDe(item);
  return marque !== null && typeof marque === 'object' && marque.t === 'ajout'
    && typeof marque.auteur === 'string' && marque.auteur.toLowerCase() === auteur;
}

function signature(doc: Y.Doc, cles: Iterable<string> = ALL_SECTION_KEYS): Map<string, Run[]> {
  const sortie = new Map<string, Run[]>();
  for (const cle of cles) {
    const runs: Run[] = [];
    collecterRuns(doc.getXmlFragment(FRAGMENT(cle)), runs);
    sortie.set(cle, runs);
  }
  return sortie;
}

function sectionDeType(doc: Y.Doc, type: any, noms: Map<any, string>): string | null | 'meta' {
  let courant = type;
  let garde = 0;
  while (courant && courant._item && garde < 1000) {
    courant = courant._item.parent;
    garde += 1;
  }
  const nom = noms.get(courant);
  if (nom === undefined) return null;
  if (nom === 'meta') return 'meta';
  return ALL_SECTION_KEYS.find((c) => FRAGMENT(c) === nom) ?? null;
}

function sectionsCandidates(doc: Y.Doc, update: Uint8Array): Set<string> | null {
  try {
    const decode = Y.decodeUpdate(update);
    const noms = new Map<any, string>();
    doc.share.forEach((type, nom) => noms.set(type, nom));
    const nouveaux = new Map<number, Array<{ clock: number; len: number; item: any }>>();
    for (const struct of decode.structs as any[]) {
      if (!(struct instanceof Y.Item)) continue;
      let liste = nouveaux.get(struct.id.client);
      if (!liste) { liste = []; nouveaux.set(struct.id.client, liste); }
      liste.push({ clock: struct.id.clock, len: struct.length, item: struct });
    }
    const dansUpdate = (id: { client: number; clock: number }) => {
      const liste = nouveaux.get(id.client);
      if (!liste) return null;
      for (const e of liste) if (id.clock >= e.clock && id.clock < e.clock + e.len) return e.item;
      return null;
    };
    const resultat = new Set<string>();
    let incertain = false;
    const sectionDeId = (id: { client: number; clock: number }, profondeur: number): string | null | 'meta' | undefined => {
      if (profondeur > 200) return undefined;
      const existant = Y.getItem(doc.store, id as any) as any;
      if (existant && existant instanceof Y.Item) return sectionDeType(doc, existant.parent, noms);
      const neuf = dansUpdate(id);
      if (neuf) return sectionDeStruct(neuf, profondeur + 1);
      return undefined;
    };
    const sectionDeStruct = (struct: any, profondeur: number): string | null | 'meta' | undefined => {
      const parent = struct.parent;
      if (typeof parent === 'string') {
        const nom = parent;
        if (nom === 'meta') return 'meta';
        return ALL_SECTION_KEYS.find((c) => FRAGMENT(c) === nom) ?? null;
      }
      if (parent && typeof parent === 'object' && 'client' in parent && 'clock' in parent && !(parent instanceof Y.AbstractType)) {
        const item = (Y.getItem(doc.store, parent) as any) ?? dansUpdate(parent);
        if (!item) return undefined;
        if (item instanceof Y.Item && item.content instanceof Y.ContentType) {
          if (item.content.type && (item.content.type as any)._item !== undefined && Y.getItem(doc.store, parent)) return sectionDeType(doc, item.content.type, noms);
          return sectionDeStruct(item, profondeur + 1);
        }
        return undefined;
      }
      if (parent instanceof Y.AbstractType) return sectionDeType(doc, parent, noms);
      const reference = struct.origin ?? struct.rightOrigin;
      if (reference) return sectionDeId(reference, profondeur);
      return undefined;
    };
    for (const struct of decode.structs as any[]) {
      if (!(struct instanceof Y.Item)) continue;
      const s = sectionDeStruct(struct, 0);
      if (s === undefined) { incertain = true; break; }
      if (s && s !== 'meta') resultat.add(s);
    }
    if (!incertain) {
      for (const [client, plages] of decode.ds.clients as Map<number, Array<{ clock: number; len: number }>>) {
        for (const plage of plages) {
          for (let clock = plage.clock; clock < plage.clock + plage.len; ) {
            const item = Y.getItem(doc.store, { client, clock } as any) as any;
            if (!item) { incertain = true; break; }
            if (item instanceof Y.Item) {
              const s = sectionDeType(doc, item.parent, noms);
              if (s === null) { incertain = true; break; }
              if (s !== 'meta') resultat.add(s);
            }
            clock = item.id.clock + item.length;
          }
          if (incertain) break;
        }
        if (incertain) break;
      }
    }
    return incertain ? null : resultat;
  } catch {
    return null;
  }
}

function totalCars(runs: Run[]): number {
  let n = 0;
  for (const r of runs) n += r.len;
  return n;
}

function comparerPositions(a: Run[], b: Run[]): { marque: boolean; validation: boolean; autres: boolean } {
  const sortie = { marque: false, validation: false, autres: false };
  let i = 0;
  let j = 0;
  let resteA = a.length ? a[0].len : 0;
  let resteB = b.length ? b[0].len : 0;
  while (i < a.length && j < b.length) {
    const pas = Math.min(resteA, resteB);
    const ra = a[i];
    const rb = b[j];
    if (rb.ia !== '' && rb.ia !== ra.ia) sortie.marque = true;
    else if (ra.ia !== '' && rb.ia === '') sortie.validation = true;
    if (ra.autres !== rb.autres) sortie.autres = true;
    resteA -= pas;
    resteB -= pas;
    if (resteA === 0) { i += 1; resteA = i < a.length ? a[i].len : 0; }
    if (resteB === 0) { j += 1; resteB = j < b.length ? b[j].len : 0; }
  }
  return sortie;
}

function validesParIdentite(avant: Run[], apres: Run[]): number {
  const parClient = new Map<number, Run[]>();
  for (const r of apres) {
    let liste = parClient.get(r.client);
    if (!liste) { liste = []; parClient.set(r.client, liste); }
    liste.push(r);
  }
  for (const liste of parClient.values()) liste.sort((x, y) => x.clock - y.clock);
  let total = 0;
  for (const r of avant) {
    if (r.ia === '') continue;
    const liste = parClient.get(r.client);
    if (!liste) continue;
    let bas = 0;
    let haut = liste.length;
    while (bas < haut) {
      const milieu = (bas + haut) >> 1;
      if (liste[milieu].clock + liste[milieu].len <= r.clock) bas = milieu + 1;
      else haut = milieu;
    }
    for (let k = bas; k < liste.length && liste[k].clock < r.clock + r.len; k += 1) {
      const debut = Math.max(r.clock, liste[k].clock);
      const fin = Math.min(r.clock + r.len, liste[k].clock + liste[k].len);
      if (fin > debut && liste[k].ia === '') total += fin - debut;
    }
  }
  return total;
}

function contientFormat(doc: Y.Doc, update: Uint8Array): boolean {
  try {
    const decode = Y.decodeUpdate(update);
    for (const struct of decode.structs as any[]) {
      if (struct instanceof Y.Item && (struct.content instanceof Y.ContentFormat || struct.parentSub !== null)) return true;
    }
    let examines = 0;
    for (const [client, plages] of decode.ds.clients as Map<number, Array<{ clock: number; len: number }>>) {
      const structs = doc.store.clients.get(client) as any[] | undefined;
      if (!structs) continue;
      for (const plage of plages) {
        let i = Y.findIndexSS(structs, plage.clock);
        while (i < structs.length && structs[i].id.clock < plage.clock + plage.len) {
          const item = structs[i];
          if (item instanceof Y.Item && (item.content instanceof Y.ContentFormat || item.parentSub !== null)) return true;
          examines += 1;
          if (examines > EXAMEN_MAX) return true;
          i += 1;
        }
      }
    }
    return false;
  } catch {
    return true;
  }
}

function sectionDe(doc: Y.Doc, item: any, noms: Map<any, string>): string | null | 'meta' {
  let type: any = item.parent;
  let garde = 0;
  while (type && type._item && garde < 1000) {
    type = type._item.parent;
    garde += 1;
  }
  const nom = noms.get(type);
  if (nom === undefined) return null;
  if (nom === 'meta') return 'meta';
  const cle = ALL_SECTION_KEYS.find((c) => FRAGMENT(c) === nom);
  return cle ?? null;
}

function estRelecture(item: any, noms: Map<any, string>): boolean {
  const parent = item.parent;
  const nom = noms.get(parent);
  if (nom === RACINE_RELECTURE) return true;
  return nom === 'meta' && item.parentSub === META_RELECTURE;
}

function dansNouveauBloc(item: any, avant: Map<number, number>): boolean {
  let type: any = item.parent;
  let garde = 0;
  while (type && garde < 1000) {
    const p = type._item;
    if (p && p.id.clock >= (avant.get(p.id.client) ?? 0) && type instanceof Y.XmlElement) return true;
    type = p ? p.parent : null;
    garde += 1;
  }
  return false;
}

const isCalloutTitle = (item: any): boolean =>
  item.parentSub === 'title' && item.parent instanceof Y.XmlElement && item.parent.nodeName === CALLOUT_NODE;

const textValue = (item: any): string => {
  const value = item?.content?.arr?.at(-1);
  return typeof value === 'string' ? value : '';
};

const writtenInLabel = (before: string, after: string): number =>
  (after === '' || after === before ? 0 : Math.max(after.length - before.length, 1));

function sectionLayout(doc: Y.Doc): { titles: Map<string, unknown>; order: string[] | null; present: string[] } {
  const meta = doc.getMap('meta');
  const titles = new Map<string, unknown>();
  for (const key of EXTRA_KEYS) if (meta.has(sectionTitleKey(key))) titles.set(key, meta.get(sectionTitleKey(key)));
  const present = [...CLES_SECTIONS, ...EXTRA_KEYS.filter((key) => titles.has(key) || doc.getXmlFragment(FRAGMENT(key)).length > 0)];
  return { titles, order: readSectionOrder(meta.get(SECTION_ORDER_META)), present };
}

export function resumerUpdate(docAvant: Y.Doc, update: Uint8Array, auteur: string | null = null): ResumeUpdate {
  const clone = new Y.Doc({ gc: false });
  Y.applyUpdate(clone, Y.encodeStateAsUpdate(docAvant));
  try {
    return appliquerEtResumer(clone, update, 'remote', auteur);
  } finally {
    clone.destroy();
  }
}

export function appliquerEtResumer(doc: Y.Doc, update: Uint8Array, origine: unknown, auteurBrut: string | null = null): ResumeUpdate {
  const clone = doc;
  const auteur = typeof auteurBrut === 'string' ? auteurBrut.toLowerCase() : '';
  const enAttente = doc.store.pendingStructs !== null || doc.store.pendingDs !== null;
  const analyserFormat = enAttente || contientFormat(doc, update);
  const candidates = analyserFormat && !enAttente ? sectionsCandidates(doc, update) : null;
  const signatureAvant = analyserFormat ? signature(doc, candidates ?? ALL_SECTION_KEYS) : new Map<string, Run[]>();

  const layoutBefore = sectionLayout(doc);

  const sections = new Set<string>();
  const sectionsTexte = new Set<string>();
  const sectionsFormat = new Set<string>();
  const clients = new Set<number>();
  let carAjoutes = 0;
  let carSupprimes = 0;
  let carSuggeres = 0;
  let labelChars = 0;
  let nouveauBlocTexte = false;
  let elementsInseres = false;
  let elementsSupprimes = false;
  let attributsOuMeta = false;
  let applique = false;
  let vuRelecture = false;
  let vuAutre = false;

  const surTransaction = (tr: any) => {
    applique = true;
    const noms = new Map<any, string>();
    clone.share.forEach((type, nom) => noms.set(type, nom));
    const debut: Map<number, number> = tr.beforeState;

    const marquer = (item: any, ensembleTexte: boolean, format: boolean) => {
      const s = sectionDe(clone, item, noms);
      if (s === 'meta') return;
      if (s) {
        sections.add(s);
        if (ensembleTexte) sectionsTexte.add(s);
        if (format) sectionsFormat.add(s);
      }
    };

    tr.afterState.forEach((fin: number, client: number) => {
      const depart = debut.get(client) ?? 0;
      if (fin <= depart) return;
      clients.add(client);
      const structs = clone.store.clients.get(client) as any[];
      for (let i = Y.findIndexSS(structs, depart); i < structs.length; i += 1) {
        const item = structs[i];
        if (!(item instanceof Y.Item)) continue;
        if (estRelecture(item, noms)) { vuRelecture = true; continue; }
        vuAutre = true;
        const contenu = item.content;
        if (contenu instanceof Y.ContentString) {
          if (item.deleted) continue;
          if (ajoutDe(item, auteur)) {
            carSuggeres += contenu.str.length;
            marquer(item, true, false);
          } else {
            carAjoutes += contenu.str.length;
            marquer(item, true, false);
            if (dansNouveauBloc(item, debut)) nouveauBlocTexte = true;
          }
        } else if (contenu instanceof Y.ContentFormat) {
          marquer(item, false, true);
        } else if (contenu instanceof Y.ContentType) {
          if (item.deleted) continue;
          elementsInseres = true;
          marquer(item, false, false);
        } else if (item.parentSub !== null && !item.deleted && isCalloutTitle(item)) {
          const before = textValue(item.left);
          const after = textValue(item);
          labelChars += writtenInLabel(before, after);
          if (after === '') carSupprimes += before.length;
          marquer(item, true, false);
        } else if (item.parentSub !== null && !item.deleted) {
          // Section titles are compared before and after the update instead.
          if (sectionDe(clone, item, noms) === 'meta' && item.parentSub.startsWith(SECTION_TITLE_PREFIX)) continue;
          attributsOuMeta = true;
          marquer(item, false, true);
        }
      }
    });

    Y.iterateDeletedStructs(tr, tr.deleteSet, (struct: any) => {
      if (!(struct instanceof Y.Item)) return;
      if (struct.id.clock >= (debut.get(struct.id.client) ?? 0)) return;
      if (estRelecture(struct, noms)) { vuRelecture = true; return; }
      vuAutre = true;
      const contenu = struct.content;
      if (contenu instanceof Y.ContentString) {
        carSupprimes += contenu.str.length;
        marquer(struct, true, false);
      } else if (contenu instanceof Y.ContentType) {
        elementsSupprimes = true;
        marquer(struct, true, false);
      } else if (contenu instanceof Y.ContentFormat) {
        marquer(struct, false, true);
      } else if (struct.parentSub !== null && isCalloutTitle(struct)) {
        if ((struct.parent as any)._map.get('title') === struct) {
          elementsSupprimes = true;
          marquer(struct, true, false);
        }
      } else if (struct.parentSub !== null) {
        if (sectionDe(clone, struct, noms) === 'meta' && struct.parentSub.startsWith(SECTION_TITLE_PREFIX)) return;
        attributsOuMeta = true;
        marquer(struct, false, true);
      }
    });
  };

  clone.on('afterTransaction', surTransaction);
  try {
    Y.applyUpdate(clone, update, origine);
  } finally {
    clone.off('afterTransaction', surTransaction);
  }

  const layoutAfter = sectionLayout(clone);
  for (const key of EXTRA_KEYS) {
    const before = layoutBefore.titles.get(key);
    const after = layoutAfter.titles.get(key);
    if (before === after) continue;
    sections.add(key);
    if (after === undefined) {
      elementsSupprimes = true;
      continue;
    }
    elementsInseres = true;
    const previous = typeof before === 'string' ? before : '';
    const next = typeof after === 'string' ? after : '';
    labelChars += writtenInLabel(previous, next);
    if (next === '') carSupprimes += previous.length;
  }
  if (layoutBefore.order?.join() !== layoutAfter.order?.join()) {
    const present = layoutAfter.present;
    for (const key of movedSections(orderSections(layoutBefore.order, present), orderSections(layoutAfter.order, present))) sections.add(key);
  }

  const categories = new Set<NatureUpdate>();
  let validationsRetenues: Record<string, number> = {};
  if (applique) {
    if (carAjoutes > 0) categories.add(carAjoutes >= SEUIL_COLLAGE || nouveauBlocTexte ? 'collage' : 'ecriture');
    else if (elementsInseres || labelChars > 0) categories.add('ecriture');
    if (carSupprimes > 0 || elementsSupprimes) categories.add('suppression');

    const validations: Record<string, number> = {};
    let formatNet = attributsOuMeta;
    if (analyserFormat) {
      const signatureApres = signature(clone, sectionsFormat);
      for (const cle of sectionsFormat) {
        const a = signatureAvant.get(cle) ?? [];
        const b = signatureApres.get(cle) ?? [];
        const retires = validesParIdentite(a, b);
        if (retires > 0) {
          validations[cle] = retires;
          categories.add('validation_ia');
        }
        if (sectionsTexte.has(cle)) continue;
        let trouve = retires > 0;
        if (totalCars(a) === totalCars(b)) {
          const diff = comparerPositions(a, b);
          if (diff.marque) { categories.add('marque_ia'); trouve = true; }
          if (diff.autres) { categories.add('mise_en_forme'); trouve = true; }
          if (diff.validation) trouve = true;
        }
        if (!trouve) formatNet = true;
      }
    }
    if (formatNet && categories.size === 0) categories.add('mise_en_forme');
    else if (attributsOuMeta) categories.add('mise_en_forme');
    validationsRetenues = validations;
  }

  const ordre = ALL_SECTION_KEYS.filter((c) => sections.has(c));
  if (applique && vuRelecture && !vuAutre) {
    return { nature: 'relecture', sections: [], carAjoutes: 0, carSupprimes: 0, clientIds: [...clients].sort((x, y) => x - y), validations: {} };
  }
  const nature: NatureUpdate = categories.size === 0 ? 'ecriture' : categories.size === 1 ? [...categories][0] : 'mixte';
  return {
    nature,
    sections: ordre,
    carAjoutes: carAjoutes + labelChars,
    carSupprimes,
    ...(carSuggeres > 0 ? { carSuggeres } : {}),
    clientIds: [...clients].sort((x, y) => x - y),
    validations: validationsRetenues,
  };
}
