import * as Y from 'yjs';
import { CLES_SECTIONS } from './reportDraftMigration';
import { FRAGMENT, INVISIBLES_RE, exceptionValide } from './reportRichText';
import { mentionValide, estTypeMention, EMPREINTE_RE as EMPREINTE_MENTION_RE, CHEMIN_OCTETS_MAX as MENTION_LONGUEUR_MAX, copieMention } from './reportMentionsModele';
import type { Mention } from './reportMentionsModele';
import { liensValides, refsDe, FORMATS_SOURCE_PAR_UPDATE_MAX, REFS_DOC_MAX, NOUVEAUX_PAR_UPDATE_MAX } from './reportLiensModele';
import type { Ref } from './reportLiensModele';

export type OperationException = { section: string; op: 'pose' | 'retrait'; valeur: string; raison?: string };

export type ResultatValidation = { ok: true; mentions?: Mention[]; images?: string[]; exceptions?: OperationException[]; liens?: Ref[]; poses?: number } | { ok: false; raison: string };

const MENTIONS_MAX = 200;
const IMAGES_MAX = 50;
const NOTES_UPDATE_MAX = 50;
const EXCEPTIONS_UPDATE_MAX = 50;
const EXCEPTIONS_DOC_MAX = 200;
const NOTES_DOC_MAX = 200;
const NOTE_LONGUEUR_MAX = 1000;
const SHA256_RE = /^[0-9a-f]{64}$/;

const PROFONDEUR_MAX = 10;
const SAUTS_MAX = 100000;
const HREF_MAX = 2048;
const MODELE_MAX = 64;
const LANGAGE_MAX = 32;
const COLONNES_MAX = 20;
const LEGENDE_MAX = 300;
const LIGNES_FUSION_MAX = 100;

const RACINES = new Set(CLES_SECTIONS.map((cle) => FRAGMENT(cle)));
const CLES_META = new Set(['format', 'ia_utilisee', 'ia_modele', 'relecture_langue', 'table_matieres', 'liste_figures', 'titres_numerotes']);
const RACINE_RELECTURE = 'relecture_ignorees';
const EMPREINTE_RE = /^[a-z_]{1,40}:[0-9a-f]{16}$/;
const IGNOREES_MAX = 1000;
const NOEUDS = new Set([
  'paragraph', 'heading', 'bulletList', 'orderedList', 'listItem', 'taskList', 'taskItem',
  'blockquote', 'codeBlock', 'table', 'tableRow', 'tableHeader', 'tableCell', 'hardBreak', 'mention', 'pageBreak', 'image', 'footnote',
]);
const FEUILLES = new Set(['mention', 'pageBreak', 'image', 'footnote']);
const RACINE_SEULE = new Set(['pageBreak', 'image']);
const ALIGNEMENTS = new Set(['centre', 'droite', 'justifie']);
const COULEURS_PALETTE = 12;
const PARENTS_MENTION = new Set(['paragraph', 'heading']);
const PARENTS_NOTE = new Set(['paragraph']);
const MARQUES_SIMPLES = new Set(['bold', 'italic', 'underline', 'strike', 'code', 'superscript', 'subscript']);
const LIEN_REL = 'noopener noreferrer nofollow';
const TYPES_LISTE = new Set(['1', 'a', 'A', 'i', 'I']);
const LANGAGE_RE = /^[A-Za-z0-9_+#.-]*$/;

const NATURES = new Set(['constat', 'interpretation', 'hypothese']);
const CONFIANCES = new Set(['faible', 'moyenne', 'elevee']);

const entier = (v: unknown, min: number, max: number): boolean =>
  typeof v === 'number' && Number.isInteger(v) && v >= min && v <= max;

const objetSimple = (v: unknown): v is Record<string, unknown> => {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
};

const ATTRIBUTS: Record<string, Record<string, (v: unknown) => boolean>> = {
  paragraph: {
    nature: (v) => typeof v === 'string' && NATURES.has(v),
    confiance: (v) => typeof v === 'string' && CONFIANCES.has(v),
    alignement: (v) => typeof v === 'string' && ALIGNEMENTS.has(v),
  },
  heading: {
    level: (v) => entier(v, 1, 3),
    alignement: (v) => typeof v === 'string' && ALIGNEMENTS.has(v),
  },
  taskItem: { checked: (v) => typeof v === 'boolean' },
  orderedList: {
    start: (v) => entier(v, 0, 1_000_000),
    type: (v) => typeof v === 'string' && TYPES_LISTE.has(v),
  },
  codeBlock: { language: (v) => typeof v === 'string' && v.length <= LANGAGE_MAX && LANGAGE_RE.test(v) },
  table: {
    legende: (v) => typeof v === 'string' && v.length >= 1 && v.length <= LEGENDE_MAX && v.replace(INVISIBLES_RE, '') === v,
  },
  tableCell: {
    fond: (v) => entier(v, 0, COULEURS_PALETTE - 1),
    colspan: (v) => entier(v, 1, COLONNES_MAX),
    rowspan: (v) => entier(v, 1, LIGNES_FUSION_MAX),
    colwidth: (v) => Array.isArray(v) && v.length <= COLONNES_MAX && v.every((x) => entier(x, 0, 10_000)),
  },
};
ATTRIBUTS.tableHeader = ATTRIBUTS.tableCell;
ATTRIBUTS.image = {
  sha256: (v) => typeof v === 'string' && SHA256_RE.test(v),
  largeur: (v) => entier(v, 10, 100),
  alignement: (v) => v === 'gauche' || v === 'droite',
  legende: ATTRIBUTS.table.legende,
};
ATTRIBUTS.footnote = {
  texte: (v) => typeof v === 'string' && v.length >= 1 && v.length <= NOTE_LONGUEUR_MAX && v.replace(INVISIBLES_RE, '') === v,
};
const texteMention = (v: unknown): boolean => typeof v === 'string' && v.length >= 1 && v.length <= MENTION_LONGUEUR_MAX;
ATTRIBUTS.mention = {
  type: (v) => estTypeMention(v),
  id: texteMention,
  libelle: texteMention,
  empreinte: (v) => typeof v === 'string' && EMPREINTE_MENTION_RE.test(v),
};

const VALEURS_META: Record<string, (v: unknown) => boolean> = {
  format: (v) => entier(v, 0, 100),
  ia_utilisee: (v) => typeof v === 'boolean',
  ia_modele: (v) => typeof v === 'string' && v.length <= MODELE_MAX,
  relecture_langue: (v) => v === 'fr' || v === 'en',
  table_matieres: (v) => typeof v === 'boolean',
  liste_figures: (v) => typeof v === 'boolean',
  titres_numerotes: (v) => typeof v === 'boolean',
};

function valeurMarqueValide(cle: string, valeur: unknown): boolean {
  if (valeur === null) return true;
  if (MARQUES_SIMPLES.has(cle)) return objetSimple(valeur) && Object.keys(valeur).length === 0;
  if (cle === 'link') {
    if (!objetSimple(valeur)) return false;
    const cles = Object.keys(valeur);
    if (!cles.includes('href')) return false;
    for (const k of cles) {
      const v = valeur[k];
      if (k === 'href') {
        if (typeof v !== 'string' || v.length > HREF_MAX) return false;
      } else if (k === 'target') {
        if (v !== null && v !== '_blank') return false;
      } else if (k === 'rel') {
        if (v !== null && v !== LIEN_REL) return false;
      } else if (k === 'class') {
        if (v !== null) return false;
      } else {
        return false;
      }
    }
    return true;
  }
  if (cle === 'highlight') {
    if (!objetSimple(valeur)) return false;
    const cles = Object.keys(valeur);
    return cles.length === 1 && cles[0] === 'couleur' && entier(valeur.couleur, 0, COULEURS_PALETTE - 1);
  }
  if (cle === 'ia') {
    if (!objetSimple(valeur)) return false;
    const cles = Object.keys(valeur);
    if (cles.length !== 1 || cles[0] !== 'modele') return false;
    const modele = valeur.modele;
    return modele === null || (typeof modele === 'string' && modele.length <= MODELE_MAX);
  }
  if (cle === 'neutralisation') return exceptionValide(valeur);
  if (cle === 'source') return liensValides(valeur);
  return false;
}

type Info = { racine: string | null; pere: any | null; sub: string | null };
type Position = Info | 'gc' | null;

const DELETIONS_MAX = 200000;

export function validerUpdateRapport(doc: Y.Doc, octets: Uint8Array): ResultatValidation {
  let structs: any[];
  let suppressions: Map<number, { clock: number; len: number }[]>;
  try {
    const decode = Y.decodeUpdate(octets);
    structs = decode.structs as any[];
    suppressions = (decode.ds as any).clients;
  } catch {
    return { ok: false, raison: 'decodage' };
  }

  const index = new Map<number, any[]>();
  for (const s of structs) {
    if (s instanceof Y.Item || s instanceof Y.GC) {
      const liste = index.get(s.id.client);
      if (liste) liste.push(s);
      else index.set(s.id.client, [s]);
    }
  }
  for (const liste of index.values()) liste.sort((a, b) => a.id.clock - b.id.clock);

  const enUpdate = (id: { client: number; clock: number }): any | null => {
    const liste = index.get(id.client);
    if (!liste) return null;
    let bas = 0;
    let haut = liste.length - 1;
    while (bas <= haut) {
      const milieu = (bas + haut) >> 1;
      const s = liste[milieu];
      if (id.clock < s.id.clock) haut = milieu - 1;
      else if (id.clock >= s.id.clock + s.length) bas = milieu + 1;
      else return s;
    }
    return null;
  };

  const localiser = (id: { client: number; clock: number }): any | null => {
    const local = enUpdate(id);
    if (local) return local;
    try {
      if (Y.getState(doc.store, id.client) > id.clock) return Y.getItem(doc.store, id as any);
    } catch {
      return null;
    }
    return null;
  };

  const ignoreesExistantes = (): Set<string> => {
    const present = new Set<string>();
    const type: any = doc.share.get(RACINE_RELECTURE);
    if (type && type._map instanceof Map) {
      for (const [cle, item] of type._map as Map<string, any>) if (!item.deleted) present.add(cle);
    }
    return present;
  };
  let ignorees: Set<string> | null = null;

  const infos = new Map<any, Position>();
  const dansUpdate = new Set<any>(structs);
  let mentionsDansUpdate = 0;
  let imagesDansUpdate = 0;
  let notesDansUpdate = 0;
  let notesExistantes: number | null = null;
  const imagesTouchees = new Map<string, { client: number; clock: number }>();
  const exceptionsTouchees = new Map<string, { client: number; clock: number }>();
  const codesCandidats = new Map<string, { client: number; clock: number }>();
  const neutralisationsDansUpdate = new Set<string>();
  const liensTouchees = new Map<string, { client: number; clock: number }>();
  const sourcesDansUpdate = new Set<string>();
  let formatsException = 0;
  let formatsSource = 0;
  const mentionsTouchees = new Map<string, { client: number; clock: number }>();
  const attributsVus = new Set<string>();
  const cleId = (id: { client: number; clock: number }): string => `${id.client}:${id.clock}`;
  const toucher = (item: any): void => {
    mentionsTouchees.set(cleId(item.id), { client: item.id.client, clock: item.id.clock });
  };
  const toucherException = (item: any): void => {
    exceptionsTouchees.set(cleId(item.id), { client: item.id.client, clock: item.id.clock });
  };
  const toucherImage = (item: any): void => {
    imagesTouchees.set(cleId(item.id), { client: item.id.client, clock: item.id.clock });
  };
  const dejaDansDoc = (id: { client: number; clock: number }): boolean => Y.getState(doc.store, id.client) > id.clock;

  const infoStore = (item: any): Position => {
    const parent = item.parent;
    if (!(parent instanceof Y.AbstractType)) return 'gc';
    if ((parent as any)._item) return { racine: null, pere: (parent as any)._item, sub: item.parentSub ?? null };
    const nom = Y.findRootTypeKey(parent);
    return { racine: nom, pere: null, sub: item.parentSub ?? null };
  };

  const infoExplicite = (item: any): Position => {
    if (typeof item.parent === 'string') return { racine: item.parent, pere: null, sub: item.parentSub ?? null };
    const pere = localiser(item.parent);
    if (!pere) return null;
    if (!(pere instanceof Y.Item)) return 'gc';
    return { racine: null, pere, sub: item.parentSub ?? null };
  };

  const infoDe = (depart: any): Position => {
    const chaine: any[] = [];
    const vus = new Set<any>();
    let cur = depart;
    let base: Position = null;
    for (let sauts = 0; ; sauts += 1) {
      if (sauts > SAUTS_MAX) return null;
      if (infos.has(cur)) { base = infos.get(cur) as Position; break; }
      if (!(cur instanceof Y.Item)) { base = 'gc'; break; }
      if (vus.has(cur)) return null;
      vus.add(cur);
      if (cur.parent instanceof Y.AbstractType) { base = infoStore(cur); infos.set(cur, base); break; }
      chaine.push(cur);
      if (cur.parent !== null && cur.parent !== undefined) { base = infoExplicite(cur); break; }
      const voisin = cur.origin || cur.rightOrigin;
      if (!voisin) return null;
      const suivant = localiser(voisin);
      if (!suivant) return null;
      cur = suivant;
    }
    for (const c of chaine) infos.set(c, base);
    return base;
  };

  const profondeur = (item: any): number => {
    let n = 0;
    let cur = item;
    for (;;) {
      const info = infoDe(cur);
      if (!info || info === 'gc' || !info.pere) return n;
      n += 1;
      if (n > PROFONDEUR_MAX) return n;
      cur = info.pere;
    }
  };

  const verifierAttribut = (nomNoeud: string, cle: string, contenu: any): boolean => {
    const regles = ATTRIBUTS[nomNoeud];
    if (!regles || !Object.prototype.hasOwnProperty.call(regles, cle)) return false;
    if (!Array.isArray(contenu.arr) || contenu.arr.length !== 1) return false;
    return regles[cle](contenu.arr[0]);
  };

  for (const s of structs) {
    if (!(s instanceof Y.Item)) continue;
    const contenu: any = s.content;
    if (contenu instanceof Y.ContentDeleted) continue;

    const info = infoDe(s);
    if (info === 'gc') continue;
    if (!info) return { ok: false, raison: 'parent introuvable' };

    if (profondeur(s) > PROFONDEUR_MAX) return { ok: false, raison: 'profondeur' };

    if (info.pere === null) {
      const racine = info.racine;
      if (racine === 'meta') {
        if (!(contenu instanceof Y.ContentAny) || info.sub === null || !CLES_META.has(info.sub)) {
          return { ok: false, raison: 'meta' };
        }
        const arr = contenu.arr;
        if (!Array.isArray(arr) || arr.length !== 1 || !VALEURS_META[info.sub](arr[0])) {
          return { ok: false, raison: 'meta' };
        }
        continue;
      }
      if (racine === RACINE_RELECTURE) {
        if (!(contenu instanceof Y.ContentAny) || info.sub === null || !EMPREINTE_RE.test(info.sub)) {
          return { ok: false, raison: 'relecture' };
        }
        const arr = contenu.arr;
        if (!Array.isArray(arr) || arr.length !== 1 || arr[0] !== true) return { ok: false, raison: 'relecture' };
        if (ignorees === null) ignorees = ignoreesExistantes();
        ignorees.add(info.sub);
        if (ignorees.size > IGNOREES_MAX) return { ok: false, raison: 'relecture' };
        continue;
      }
      if (racine === null || !RACINES.has(racine)) return { ok: false, raison: 'racine' };
      if (info.sub !== null) return { ok: false, raison: 'racine' };
    }

    const parentType: any = info.pere ? (info.pere.content instanceof Y.ContentType ? info.pere.content.type : null) : null;
    if (info.pere && !(parentType instanceof Y.XmlElement) && !(parentType instanceof Y.XmlText)) {
      return { ok: false, raison: 'parent' };
    }

    if (parentType instanceof Y.XmlText) {
      if (info.sub !== null) return { ok: false, raison: 'attribut' };
      if (contenu instanceof Y.ContentString) continue;
      if (contenu instanceof Y.ContentFormat) {
        const cle = (contenu as any).key;
        const valeur = (contenu as any).value;
        const connue = MARQUES_SIMPLES.has(cle) || cle === 'link' || cle === 'ia' || cle === 'highlight' || cle === 'neutralisation' || cle === 'source';
        if (!connue || !valeurMarqueValide(cle, valeur)) return { ok: false, raison: 'marque' };
        if (cle === 'neutralisation') {
          formatsException += 1;
          if (formatsException > EXCEPTIONS_UPDATE_MAX) return { ok: false, raison: 'exceptions' };
          toucherException(info.pere);
          neutralisationsDansUpdate.add(cleId(info.pere.id));
        } else if (cle === 'source') {
          if (valeur !== null) {
            formatsSource += 1;
            if (formatsSource > FORMATS_SOURCE_PAR_UPDATE_MAX) return { ok: false, raison: 'liens' };
            sourcesDansUpdate.add(cleId(info.pere.id));
            liensTouchees.set(cleId(info.pere.id), { client: info.pere.id.client, clock: info.pere.id.clock });
          }
        } else if (cle === 'code') {
          codesCandidats.set(cleId(info.pere.id), { client: info.pere.id.client, clock: info.pere.id.clock });
        }
        continue;
      }
      return { ok: false, raison: 'contenu' };
    }

    const parentEstMention = parentType instanceof Y.XmlElement && parentType.nodeName === 'mention';
    if (parentEstMention && info.sub === null) return { ok: false, raison: 'mention' };
    if (parentType instanceof Y.XmlElement && FEUILLES.has(parentType.nodeName) && info.sub === null) {
      return { ok: false, raison: 'feuille' };
    }

    if (info.sub !== null) {
      if (!(contenu instanceof Y.ContentAny)) return { ok: false, raison: 'attribut' };
      if (!(parentType instanceof Y.XmlElement)) return { ok: false, raison: 'attribut' };
      if (parentEstMention && (!dansUpdate.has(info.pere) || dejaDansDoc(info.pere.id))) {
        return { ok: false, raison: 'mention_immuable' };
      }
      if (!verifierAttribut(parentType.nodeName, info.sub, contenu)) return { ok: false, raison: 'attribut' };
      if (parentType.nodeName === 'image' && info.sub === 'sha256') toucherImage(info.pere);
      if (parentEstMention) {
        const cleAttribut = `${cleId(info.pere.id)}/${info.sub}`;
        if (attributsVus.has(cleAttribut)) return { ok: false, raison: 'mention' };
        attributsVus.add(cleAttribut);
        toucher(info.pere);
      }
      continue;
    }

    if (!(contenu instanceof Y.ContentType)) return { ok: false, raison: 'contenu' };
    const type: any = contenu.type;
    if (type instanceof Y.XmlElement) {
      if (!NOEUDS.has(type.nodeName)) return { ok: false, raison: 'noeud' };
      if (RACINE_SEULE.has(type.nodeName) && info.pere) return { ok: false, raison: 'racine_seule' };
      if (type.nodeName === 'image') {
        toucherImage(s);
        imagesDansUpdate += 1;
        if (imagesDansUpdate > IMAGES_MAX) return { ok: false, raison: 'images' };
      }
      if (type.nodeName === 'footnote') {
        if (!info.pere || !(parentType instanceof Y.XmlElement) || !PARENTS_NOTE.has(parentType.nodeName)) {
          return { ok: false, raison: 'note' };
        }
        notesDansUpdate += 1;
        if (notesDansUpdate > NOTES_UPDATE_MAX) return { ok: false, raison: 'notes' };
        if (notesExistantes === null) notesExistantes = compterNotes(doc);
        if (notesExistantes + notesDansUpdate > NOTES_DOC_MAX) return { ok: false, raison: 'notes' };
      }
      if (type.nodeName === 'mention') {
        if (!info.pere || !(parentType instanceof Y.XmlElement) || !PARENTS_MENTION.has(parentType.nodeName)) {
          return { ok: false, raison: 'mention' };
        }
        toucher(s);
        mentionsDansUpdate += 1;
        if (mentionsDansUpdate > MENTIONS_MAX) return { ok: false, raison: 'mentions' };
      }
    } else if (type instanceof Y.XmlText) {
      if (!info.pere) return { ok: false, raison: 'noeud' };
    } else {
      return { ok: false, raison: 'type' };
    }
  }

  for (const [cle, id] of codesCandidats) {
    if (!liensTouchees.has(cle)) {
      if (sourcesDansUpdate.has(cle)) {
        liensTouchees.set(cle, id);
      } else if (dejaDansDoc(id)) {
        const t = texteDe(doc, id);
        if (t && porteUneSource(t)) liensTouchees.set(cle, id);
      }
    }
    if (exceptionsTouchees.has(cle)) continue;
    if (neutralisationsDansUpdate.has(cle)) {
      exceptionsTouchees.set(cle, id);
      continue;
    }
    if (dejaDansDoc(id)) {
      const t = texteDe(doc, id);
      if (t && porteUneMarque(t)) exceptionsTouchees.set(cle, id);
    }
  }

  if (suppressionsToucheMention(doc, suppressions)) {
    for (const [client, plages] of suppressions) {
      for (const plage of plages) {
        for (let clock = plage.clock; clock < plage.clock + plage.len && Y.getState(doc.store, client) > clock; ) {
          const item: any = Y.getItem(doc.store, Y.createID(client, clock));
          const parent = item instanceof Y.Item ? item.parent : null;
          if (item instanceof Y.Item && item.content instanceof Y.ContentFormat && parent instanceof Y.XmlText && parent._item) {
            const cleFormat = (item.content as any).key;
            if (cleFormat === 'neutralisation' || (cleFormat === 'code' && porteUneMarque(parent))) toucherException(parent._item);
            if ((cleFormat === 'code' || cleFormat === 'source') && porteUneSource(parent) && (cleFormat === 'code' || porteUnCode(parent))) {
              liensTouchees.set(cleId(parent._item.id), { client: parent._item.id.client, clock: parent._item.id.clock });
            }
          }
          if (item instanceof Y.Item && item.parentSub !== null && parent instanceof Y.XmlElement && parent._item) {
            if (parent.nodeName === 'mention') toucher(parent._item);
            else if (parent.nodeName === 'image') toucherImage(parent._item);
          }
          clock = item.id.clock + item.length;
        }
      }
    }
  }

  if (mentionsTouchees.size === 0 && imagesTouchees.size === 0 && exceptionsTouchees.size === 0 && liensTouchees.size === 0) return { ok: true };
  let resultat: ResultatValidation = mentionsTouchees.size === 0
    ? { ok: true }
    : verifierMentionsSurClone(doc, octets, mentionsTouchees, dejaDansDoc);
  if (!resultat.ok) return resultat;
  if (imagesTouchees.size > 0) {
    const images = verifierImagesSurClone(doc, octets, imagesTouchees, dejaDansDoc);
    if (!images.ok) return images;
    if (images.images) resultat = { ...resultat, images: images.images };
  }
  if (exceptionsTouchees.size > 0) {
    const exceptions = verifierExceptionsSurClone(doc, octets, exceptionsTouchees, dejaDansDoc);
    if (!exceptions.ok) return exceptions;
    if (exceptions.exceptions) resultat = { ...resultat, exceptions: exceptions.exceptions };
  }
  if (liensTouchees.size > 0) {
    const liens = verifierLiensSurClone(doc, octets, liensTouchees);
    if (!liens.ok) return liens;
    if (liens.liens) resultat = { ...resultat, liens: liens.liens };
  }
  if (formatsSource > 0) resultat = { ...resultat, poses: formatsSource };
  return resultat;
}

type PlageException = { valeur: string; raison: string; code: boolean };

function typeVivant(type: any): boolean {
  for (let cur = type; cur; ) {
    const item = cur._item;
    if (!item) return true;
    if (item.deleted) return false;
    cur = item.parent;
    if (!(cur instanceof Y.AbstractType)) return false;
  }
  return true;
}

function racineEtCode(type: any): { racine: string | null; dansCode: boolean } {
  let dansCode = false;
  let cur = type;
  for (let sauts = 0; cur && sauts <= PROFONDEUR_MAX + 4; sauts += 1) {
    if (cur instanceof Y.XmlElement && cur.nodeName === 'codeBlock') dansCode = true;
    const item = cur._item;
    if (!item) {
      const nom = Y.findRootTypeKey(cur);
      return { racine: nom, dansCode };
    }
    cur = item.parent;
    if (!(cur instanceof Y.AbstractType)) return { racine: null, dansCode };
  }
  return { racine: null, dansCode };
}

function plagesException(type: Y.XmlText): PlageException[] {
  const plages: PlageException[] = [];
  if (!typeVivant(type)) return plages;
  for (const op of type.toDelta() as { insert?: unknown; attributes?: Record<string, any> }[]) {
    const marque = op.attributes ? op.attributes.neutralisation : undefined;
    if (marque === undefined || marque === null || typeof marque !== 'object') continue;
    plages.push({
      valeur: String(marque.valeur),
      raison: String(marque.raison),
      code: !!op.attributes && op.attributes.code !== undefined && op.attributes.code !== null,
    });
  }
  return plages;
}

function porteUneMarque(type: Y.XmlText): boolean {
  for (const op of type.toDelta() as { attributes?: Record<string, any> }[]) {
    const marque = op.attributes ? op.attributes.neutralisation : undefined;
    if (marque !== undefined && marque !== null) return true;
  }
  return false;
}

function compterPlagesDocument(doc: Y.Doc): number {
  let total = 0;
  const parcourir = (type: any, profondeur: number): void => {
    if (profondeur > PROFONDEUR_MAX + 2) return;
    for (let item = type._start; item; item = item.right) {
      if (item.deleted || !(item.content instanceof Y.ContentType)) continue;
      const enfant: any = item.content.type;
      if (enfant instanceof Y.XmlText) {
        for (const op of enfant.toDelta() as { attributes?: Record<string, any> }[]) {
          const marque = op.attributes ? op.attributes.neutralisation : undefined;
          if (marque !== undefined && marque !== null) total += 1;
        }
      } else {
        parcourir(enfant, profondeur + 1);
      }
    }
  };
  for (const racine of RACINES) {
    const type: any = doc.share.get(racine);
    if (type) parcourir(type, 0);
  }
  return total;
}

function texteDe(doc: Y.Doc, id: { client: number; clock: number }): Y.XmlText | null {
  if (Y.getState(doc.store, id.client) <= id.clock) return null;
  const item: any = Y.getItem(doc.store, id as any);
  if (!(item instanceof Y.Item) || !(item.content instanceof Y.ContentType)) return null;
  const type: any = item.content.type;
  return type instanceof Y.XmlText ? type : null;
}

function verifierExceptionsSurClone(
  doc: Y.Doc,
  octets: Uint8Array,
  touchees: Map<string, { client: number; clock: number }>,
  dejaDansDoc: (id: { client: number; clock: number }) => boolean,
): ResultatValidation {
  const avant = new Map<string, PlageException[]>();
  for (const [cle, id] of touchees) {
    const t = dejaDansDoc(id) ? texteDe(doc, id) : null;
    avant.set(cle, t ? plagesException(t) : []);
  }

  const clone = new Y.Doc({ gc: false });
  const operations: OperationException[] = [];
  try {
    Y.applyUpdate(clone, Y.encodeStateAsUpdate(doc));
    const enAttenteAvant = clone.store.pendingStructs !== null || clone.store.pendingDs !== null;
    Y.applyUpdate(clone, octets);
    if (!enAttenteAvant && (clone.store.pendingStructs !== null || clone.store.pendingDs !== null)) {
      return { ok: false, raison: 'exception' };
    }
    const cleDe = (p: PlageException): string => `${p.valeur}\u0000${p.raison}`;
    for (const [cle, id] of touchees) {
      const t = texteDe(clone, id);
      const apres = t ? plagesException(t) : [];
      const situation = t ? racineEtCode(t) : { racine: null, dansCode: false };
      if (apres.some((p) => p.code) || (apres.length > 0 && situation.dansCode)) return { ok: false, raison: 'exception' };
      const plagesAvant = avant.get(cle) ?? [];
      const comptesAvant = new Map<string, number>();
      for (const p of plagesAvant) comptesAvant.set(cleDe(p), (comptesAvant.get(cleDe(p)) ?? 0) + 1);
      const comptesApres = new Map<string, number>();
      for (const p of apres) comptesApres.set(cleDe(p), (comptesApres.get(cleDe(p)) ?? 0) + 1);
      const section = t && situation.racine && situation.racine.startsWith('riche:') ? situation.racine.slice('riche:'.length) : null;
      const sectionAvant = (() => {
        const ancien = dejaDansDoc(id) ? texteDe(doc, id) : null;
        const r = ancien ? racineEtCode(ancien).racine : null;
        return r && r.startsWith('riche:') ? r.slice('riche:'.length) : null;
      })();
      const restantsAvant = new Map(comptesAvant);
      for (const p of apres) {
        const k = cleDe(p);
        const reste = restantsAvant.get(k) ?? 0;
        if (reste > 0) {
          restantsAvant.set(k, reste - 1);
          continue;
        }
        if (section === null) return { ok: false, raison: 'exception' };
        operations.push({ section, op: 'pose', valeur: p.valeur, raison: p.raison });
        if (operations.length > EXCEPTIONS_UPDATE_MAX) return { ok: false, raison: 'exceptions' };
      }
      const restantsApres = new Map(comptesApres);
      for (const p of plagesAvant) {
        const k = cleDe(p);
        const reste = restantsApres.get(k) ?? 0;
        if (reste > 0) {
          restantsApres.set(k, reste - 1);
          continue;
        }
        const s = section ?? sectionAvant;
        if (s === null) return { ok: false, raison: 'exception' };
        operations.push({ section: s, op: 'retrait', valeur: p.valeur });
        if (operations.length > EXCEPTIONS_UPDATE_MAX) return { ok: false, raison: 'exceptions' };
      }
      if (operations.length > EXCEPTIONS_UPDATE_MAX) return { ok: false, raison: 'exceptions' };
    }
    if (operations.some((o) => o.op === 'pose') && compterPlagesDocument(clone) > EXCEPTIONS_DOC_MAX) return { ok: false, raison: 'exceptions' };
  } catch {
    return { ok: false, raison: 'exception' };
  } finally {
    clone.destroy();
  }
  return operations.length === 0 ? { ok: true } : { ok: true, exceptions: operations };
}

function porteUnCode(type: Y.XmlText): boolean {
  for (const op of type.toDelta() as { attributes?: Record<string, any> }[]) {
    const marque = op.attributes ? op.attributes.code : undefined;
    if (marque !== undefined && marque !== null) return true;
  }
  return false;
}

function porteUneSource(type: Y.XmlText): boolean {
  for (const op of type.toDelta() as { attributes?: Record<string, any> }[]) {
    const marque = op.attributes ? op.attributes.source : undefined;
    if (marque !== undefined && marque !== null) return true;
  }
  return false;
}

type PlageLiens = { refs: Ref[]; code: boolean };

function plagesLiens(type: Y.XmlText): PlageLiens[] {
  const plages: PlageLiens[] = [];
  if (!typeVivant(type)) return plages;
  for (const op of type.toDelta() as { attributes?: Record<string, any> }[]) {
    const marque = op.attributes ? op.attributes.source : undefined;
    if (marque === undefined || marque === null) continue;
    plages.push({ refs: refsDe(marque), code: op.attributes!.code !== undefined && op.attributes!.code !== null });
  }
  return plages;
}

const cleTriplet = (r: Ref): string => `${r.t}\u0000${r.id}\u0000${r.v}\u0000${r.d ?? ''}\u0000${r.h ?? ''}`;

function compterLiensDocument(doc: Y.Doc): { triplets: Set<string> } {
  const triplets = new Set<string>();
  const parcourir = (type: any, profondeur: number): void => {
    if (profondeur > PROFONDEUR_MAX + 2) return;
    for (let item = type._start; item; item = item.right) {
      if (item.deleted || !(item.content instanceof Y.ContentType)) continue;
      const enfant: any = item.content.type;
      if (enfant instanceof Y.XmlText) {
        for (const plage of plagesLiens(enfant)) {
          for (const r of plage.refs) triplets.add(cleTriplet(r));
        }
      } else {
        parcourir(enfant, profondeur + 1);
      }
    }
  };
  for (const racine of RACINES) {
    const type: any = doc.share.get(racine);
    if (type) parcourir(type, 0);
  }
  return { triplets };
}

function verifierLiensSurClone(
  doc: Y.Doc,
  octets: Uint8Array,
  touchees: Map<string, { client: number; clock: number }>,
): ResultatValidation {
  const avant = compterLiensDocument(doc);
  const clone = new Y.Doc({ gc: false });
  const nouveaux = new Map<string, Ref>();
  try {
    Y.applyUpdate(clone, Y.encodeStateAsUpdate(doc));
    const enAttenteAvant = clone.store.pendingStructs !== null || clone.store.pendingDs !== null;
    Y.applyUpdate(clone, octets);
    if (!enAttenteAvant && (clone.store.pendingStructs !== null || clone.store.pendingDs !== null)) {
      return { ok: false, raison: 'liens' };
    }
    for (const id of touchees.values()) {
      const t = texteDe(clone, id);
      if (!t) continue;
      const plages = plagesLiens(t);
      if (plages.length === 0) continue;
      const situation = racineEtCode(t);
      if (situation.dansCode || plages.some((p) => p.code)) return { ok: false, raison: 'source' };
      for (const plage of plages) {
        for (const r of plage.refs) {
          const k = cleTriplet(r);
          if (!avant.triplets.has(k) && !nouveaux.has(k)) nouveaux.set(k, r);
        }
      }
      if (nouveaux.size > NOUVEAUX_PAR_UPDATE_MAX) return { ok: false, raison: 'liens' };
    }
    if (nouveaux.size > 0 && compterLiensDocument(clone).triplets.size > REFS_DOC_MAX) return { ok: false, raison: 'liens' };
  } catch {
    return { ok: false, raison: 'liens' };
  } finally {
    clone.destroy();
  }
  return nouveaux.size === 0 ? { ok: true } : { ok: true, liens: Array.from(nouveaux.values()) };
}

function compterNotes(doc: Y.Doc): number {
  let total = 0;
  const parcourir = (type: any, profondeur: number): void => {
    if (profondeur > PROFONDEUR_MAX + 2) return;
    for (let item = type._start; item; item = item.right) {
      if (item.deleted || !(item.content instanceof Y.ContentType)) continue;
      const enfant: any = item.content.type;
      if (enfant instanceof Y.XmlElement && enfant.nodeName === 'footnote') total += 1;
      parcourir(enfant, profondeur + 1);
    }
  };
  for (const racine of RACINES) {
    const type: any = doc.share.get(racine);
    if (type) parcourir(type, 0);
  }
  return total;
}

function suppressionsToucheMention(doc: Y.Doc, suppressions: Map<number, { clock: number; len: number }[]>): boolean {
  let total = 0;
  for (const [client, plages] of suppressions) {
    const etat = Y.getState(doc.store, client);
    for (const plage of plages) {
      if (plage.clock >= etat) continue;
      total += plage.len;
      if (total > DELETIONS_MAX) return true;
    }
  }
  return total > 0;
}

function attributsVivants(type: Y.XmlElement): Record<string, unknown> {
  return type.getAttributes() as Record<string, unknown>;
}

function memesAttributs(a: Record<string, unknown>, b: Record<string, unknown>): boolean {
  const ka = Object.keys(a);
  const kb = Object.keys(b);
  return ka.length === kb.length && ka.every((k) => Object.prototype.hasOwnProperty.call(b, k) && a[k] === b[k]);
}

function elementDe(doc: Y.Doc, id: { client: number; clock: number }, nom = 'mention'): { item: any; type: Y.XmlElement } | null {
  if (Y.getState(doc.store, id.client) <= id.clock) return null;
  const item: any = Y.getItem(doc.store, id as any);
  if (!(item instanceof Y.Item) || !(item.content instanceof Y.ContentType)) return null;
  const type: any = item.content.type;
  if (!(type instanceof Y.XmlElement) || type.nodeName !== nom) return null;
  return { item, type };
}

function verifierMentionsSurClone(
  doc: Y.Doc,
  octets: Uint8Array,
  touchees: Map<string, { client: number; clock: number }>,
  dejaDansDoc: (id: { client: number; clock: number }) => boolean,
): ResultatValidation {
  const avant = new Map<string, { vivante: boolean; attrs: Record<string, unknown> } | null>();
  for (const [cle, id] of touchees) {
    const e = dejaDansDoc(id) ? elementDe(doc, id) : null;
    avant.set(cle, e ? { vivante: !e.item.deleted, attrs: { ...attributsVivants(e.type) } } : null);
  }

  const clone = new Y.Doc({ gc: false });
  const mentions: Mention[] = [];
  try {
    Y.applyUpdate(clone, Y.encodeStateAsUpdate(doc));
    const enAttenteAvant = clone.store.pendingStructs !== null || clone.store.pendingDs !== null;
    Y.applyUpdate(clone, octets);
    if (!enAttenteAvant && (clone.store.pendingStructs !== null || clone.store.pendingDs !== null)) {
      return { ok: false, raison: 'mention' };
    }
    for (const [cle, id] of touchees) {
      const apres = elementDe(clone, id);
      const etatAvant = avant.get(cle) ?? null;
      if (etatAvant) {
        if (!etatAvant.vivante) continue;
        if (!apres || apres.item.deleted) continue;
        if (!memesAttributs(etatAvant.attrs, attributsVivants(apres.type))) return { ok: false, raison: 'mention_immuable' };
        continue;
      }
      if (!apres || apres.item.deleted) continue;
      const attrs = attributsVivants(apres.type);
      if (!mentionValide(attrs)) return { ok: false, raison: 'mention' };
      mentions.push(copieMention(attrs));
    }
  } catch {
    return { ok: false, raison: 'mention' };
  } finally {
    clone.destroy();
  }
  return mentions.length === 0 ? { ok: true } : { ok: true, mentions };
}

function verifierImagesSurClone(
  doc: Y.Doc,
  octets: Uint8Array,
  touchees: Map<string, { client: number; clock: number }>,
  dejaDansDoc: (id: { client: number; clock: number }) => boolean,
): ResultatValidation {
  const avant = new Map<string, { vivante: boolean; sha256: unknown } | null>();
  for (const [cle, id] of touchees) {
    const e = dejaDansDoc(id) ? elementDe(doc, id, 'image') : null;
    avant.set(cle, e ? { vivante: !e.item.deleted, sha256: attributsVivants(e.type).sha256 } : null);
  }

  const clone = new Y.Doc({ gc: false });
  const images: string[] = [];
  try {
    Y.applyUpdate(clone, Y.encodeStateAsUpdate(doc));
    const enAttenteAvant = clone.store.pendingStructs !== null || clone.store.pendingDs !== null;
    Y.applyUpdate(clone, octets);
    if (!enAttenteAvant && (clone.store.pendingStructs !== null || clone.store.pendingDs !== null)) {
      return { ok: false, raison: 'image' };
    }
    for (const [cle, id] of touchees) {
      const apres = elementDe(clone, id, 'image');
      const etatAvant = avant.get(cle) ?? null;
      if (etatAvant) {
        if (!etatAvant.vivante) continue;
        if (!apres || apres.item.deleted) continue;
        if (attributsVivants(apres.type).sha256 !== etatAvant.sha256) return { ok: false, raison: 'image_immuable' };
        continue;
      }
      if (!apres || apres.item.deleted) continue;
      const sha = attributsVivants(apres.type).sha256;
      if (typeof sha !== 'string' || !SHA256_RE.test(sha)) return { ok: false, raison: 'image' };
      if (!images.includes(sha)) images.push(sha);
    }
  } catch {
    return { ok: false, raison: 'image' };
  } finally {
    clone.destroy();
  }
  return images.length === 0 ? { ok: true } : { ok: true, images };
}
