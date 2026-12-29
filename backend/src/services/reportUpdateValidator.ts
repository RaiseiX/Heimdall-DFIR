import * as Y from 'yjs';
import {
  ALL_SECTION_KEYS, CALLOUTS_MAX, CALLOUT_NODE, EXTRA_KEYS, INTERIM_SOURCE_META, SECTION_ORDER_META, isCalloutTone, isInterimSource, isValidLabel, isValidSectionOrder, sectionTitleKey,
} from './reportCustomSections';
import { FRAGMENT, INVISIBLES_RE, exceptionValide } from './reportRichText';
import { mentionValide, estTypeMention, EMPREINTE_RE as EMPREINTE_MENTION_RE, CHEMIN_OCTETS_MAX as MENTION_LONGUEUR_MAX, copieMention } from './reportMentionsModele';
import type { Mention } from './reportMentionsModele';
import { liensValides, refsDe, FORMATS_SOURCE_PAR_UPDATE_MAX, REFS_DOC_MAX, NOUVEAUX_PAR_UPDATE_MAX } from './reportLiensModele';
import type { Ref } from './reportLiensModele';
import { blocValide, copieBloc, empreinteDe, estTypeBloc, BLOCS_DOC_MAX, BLOCS_UPDATE_MAX } from './reportBlocsModele';
import type { BlocSource } from './reportBlocsModele';
import { blocAnalyseValide, copieBlocAnalyse, estTypeAnalyse, ANALYSES_DOC_MAX, ANALYSES_UPDATE_MAX } from './reportAnalysesModele';
import type { BlocAnalyse } from './reportAnalysesModele';
import { PASSAGE_NODE, TLP_META_KEY, audienceMetaKey, isValidAudienceList, isTlpLevel, arePassageAttributesValid } from './reportAudienceModel';
import { PAGE_MARGIN_KEYS, isPageMargin } from './reportPageMargins';
import { createStructLocator, deletesUnknownContent, hasMalformedDeletes, storedStart } from './yjsStructLocator';

export type OperationException = { section: string; op: 'pose' | 'retrait'; valeur: string; raison?: string };

export type ResultatValidation = { ok: true; mentions?: Mention[]; images?: string[]; exceptions?: OperationException[]; liens?: Ref[]; blocs?: BlocSource[]; analyses?: BlocAnalyse[]; poses?: number; blocsTouches?: boolean } | { ok: false; raison: string };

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

const RACINES = new Set(ALL_SECTION_KEYS.map((cle) => FRAGMENT(cle)));
const CLES_META = new Set(['format', 'ia_utilisee', 'ia_modele', 'relecture_langue', 'table_matieres', 'liste_figures', 'titres_numerotes', INTERIM_SOURCE_META, TLP_META_KEY, ...PAGE_MARGIN_KEYS, ...ALL_SECTION_KEYS.map(audienceMetaKey), SECTION_ORDER_META, ...EXTRA_KEYS.map(sectionTitleKey)]);
const RACINE_RELECTURE = 'relecture_ignorees';
const EMPREINTE_RE = /^[a-z_]{1,40}:[0-9a-f]{16}$/;
const IGNOREES_MAX = 1000;
const NOEUDS = new Set([
  'paragraph', 'heading', 'bulletList', 'orderedList', 'listItem', 'taskList', 'taskItem',
  'blockquote', 'codeBlock', 'table', 'tableRow', 'tableHeader', 'tableCell', 'hardBreak', 'mention', 'pageBreak', 'image', 'footnote', 'blocSource', 'blocAnalyse', PASSAGE_NODE, CALLOUT_NODE,
]);
const FEUILLES = new Set(['mention', 'pageBreak', 'image', 'footnote', 'blocSource', 'blocAnalyse']);
const RACINE_SEULE = new Set(['pageBreak', 'image', 'blocSource', 'blocAnalyse', CALLOUT_NODE]);
const PASSAGE_BLOCKS = new Set([
  'paragraph', 'heading', 'bulletList', 'orderedList', 'taskList', 'blockquote', 'codeBlock', 'table', 'pageBreak', 'image', 'blocSource', 'blocAnalyse', CALLOUT_NODE,
]);
const CALLOUT_BLOCKS = new Set([...PASSAGE_BLOCKS].filter((name) => name !== 'pageBreak' && name !== CALLOUT_NODE));
const ALIGNEMENTS = new Set(['centre', 'droite', 'justifie']);
const COULEURS_PALETTE = 12;
const PARENTS_MENTION = new Set(['paragraph', 'heading']);
const PARENTS_NOTE = new Set(['paragraph']);
const MARQUES_SIMPLES = new Set(['bold', 'italic', 'underline', 'strike', 'code', 'superscript', 'subscript']);
const SUGGESTION_ID_RE = /^[0-9a-f]{16}$/;
const UUID_MIN_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const SUGGESTION_CARS_MAX = 400000;
const TEXTE_COTE_MAX = 200000;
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

ATTRIBUTS[PASSAGE_NODE] = {
  audiences: isValidAudienceList,
  tlp: isTlpLevel,
};

ATTRIBUTS[CALLOUT_NODE] = {
  title: isValidLabel,
  tone: isCalloutTone,
};

ATTRIBUTS.blocSource = {
  type: (v) => estTypeBloc(v),
  ref: (v) => v === null || typeof v === 'string' || objetSimple(v),
  fige: (v) => objetSimple(v),
  empreinte: (v) => typeof v === 'string' && SHA256_RE.test(v),
  figeLe: (v) => typeof v === 'string' && v.length <= 20,
};

ATTRIBUTS.blocAnalyse = {
  type: (v) => estTypeAnalyse(v),
  instantane: (v) => typeof v === 'string' && UUID_MIN_RE.test(v),
  empreinte: (v) => typeof v === 'string' && SHA256_RE.test(v),
  releveLe: (v) => typeof v === 'string' && v.length <= 20,
};

const VALEURS_META: Record<string, (v: unknown) => boolean> = {
  format: (v) => entier(v, 0, 100),
  ia_utilisee: (v) => typeof v === 'boolean',
  ia_modele: (v) => typeof v === 'string' && v.length <= MODELE_MAX,
  relecture_langue: (v) => v === 'fr' || v === 'en',
  table_matieres: (v) => typeof v === 'boolean',
  liste_figures: (v) => typeof v === 'boolean',
  titres_numerotes: (v) => typeof v === 'boolean',
  [TLP_META_KEY]: isTlpLevel,
  ...Object.fromEntries(PAGE_MARGIN_KEYS.map((key) => [key, isPageMargin])),
  ...Object.fromEntries(ALL_SECTION_KEYS.map((cle) => [audienceMetaKey(cle), isValidAudienceList])),
  [INTERIM_SOURCE_META]: isInterimSource,
  [SECTION_ORDER_META]: isValidSectionOrder,
  ...Object.fromEntries(EXTRA_KEYS.map((cle) => [sectionTitleKey(cle), isValidLabel])),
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
  if (cle === 'suggestion') {
    if (!objetSimple(valeur)) return false;
    const cles = Object.keys(valeur);
    return cles.length === 3 && cles.includes('t') && cles.includes('id') && cles.includes('auteur')
      && (valeur.t === 'ajout' || valeur.t === 'retrait')
      && typeof valeur.id === 'string' && SUGGESTION_ID_RE.test(valeur.id)
      && typeof valeur.auteur === 'string' && UUID_MIN_RE.test(valeur.auteur);
  }
  if (cle === 'neutralisation') return exceptionValide(valeur);
  if (cle === 'source') return liensValides(valeur);
  return false;
}

type Info = { racine: string | null; pere: any | null; sub: string | null };
type Position = Info | 'gc' | null;

const DELETIONS_MAX = 200000;

export type ContexteValidation = { userId: string; suggestionSeule: boolean; demandeurRevue: string | null };

export function validerUpdateRapport(doc: Y.Doc, octets: Uint8Array, ctx?: ContexteValidation): ResultatValidation {
  const resultat = validerBase(doc, octets, ctx);
  if (!resultat.ok || !ctx || ctx.suggestionSeule !== true) return resultat;
  const verdict = verifierSuggestionSeule(doc, octets, minuscule(ctx.userId));
  return verdict.ok ? resultat : verdict;
}

const minuscule = (v: unknown): string => (typeof v === 'string' ? v.toLowerCase() : '');

function validerBase(doc: Y.Doc, octets: Uint8Array, ctx?: ContexteValidation): ResultatValidation {
  const utilisateur = minuscule(ctx?.userId);
  let structs: any[];
  let suppressions: Map<number, { clock: number; len: number }[]>;
  try {
    const decode = Y.decodeUpdate(octets);
    structs = decode.structs as any[];
    suppressions = (decode.ds as any).clients;
  } catch {
    return { ok: false, raison: 'decodage' };
  }

  const localiser = createStructLocator(doc, structs, octets);
  if (!localiser || hasMalformedDeletes(suppressions)) return { ok: false, raison: 'structure' };
  if (deletesUnknownContent(doc, structs, suppressions)) return { ok: false, raison: 'unknown_deletion' };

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
  const blocsTouches = new Map<string, { client: number; clock: number }>();
  let blocsDansUpdate = 0;
  const analysesTouchees = new Map<string, { client: number; clock: number }>();
  let analysesDansUpdate = 0;
  let calloutsInUpdate = 0;
  const suggestionsTouchees = new Map<string, { client: number; clock: number }>();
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
  const toucherBloc = (item: any): void => {
    blocsTouches.set(cleId(item.id), { client: item.id.client, clock: item.id.clock });
  };
  const toucherAnalyse = (item: any): void => {
    analysesTouchees.set(cleId(item.id), { client: item.id.client, clock: item.id.clock });
  };
  const touchedPassages = new Map<string, { client: number; clock: number }>();
  const touchPassage = (item: any): void => {
    touchedPassages.set(cleId(item.id), { client: item.id.client, clock: item.id.clock });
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
    if (!(pere instanceof Y.Item) || pere.content instanceof Y.ContentDeleted) return 'gc';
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

  const isPassage = (item: any): boolean =>
    item?.content instanceof Y.ContentType && (item.content as any).type instanceof Y.XmlElement && (item.content as any).type.nodeName === PASSAGE_NODE;

  // The passage wrapper does not count, so its blocks keep the depth limit of root blocks.
  const profondeur = (item: any): number => {
    let n = 0;
    let cur = item;
    for (;;) {
      const info = infoDe(cur);
      if (!info || info === 'gc' || !info.pere) return n > 0 && isPassage(cur) ? n - 1 : n;
      n += 1;
      if (n > PROFONDEUR_MAX + 1) return n;
      cur = info.pere;
    }
  };

  const isRootPassage = (item: any): boolean => {
    if (!isPassage(item)) return false;
    const info = infoDe(item);
    return !!info && info !== 'gc' && info.pere === null;
  };

  const samePosition = (a: Position, b: Position): boolean => {
    if (a === null || b === null || a === 'gc' || b === 'gc') return a === b;
    return a.racine === b.racine && a.pere === b.pere && a.sub === b.sub;
  };

  const touchErasedAttribute = (owner: any): ResultatValidation | null => {
    const name = owner?.content instanceof Y.ContentType && owner.content.type instanceof Y.XmlElement ? owner.content.type.nodeName : null;
    if (name === 'mention') toucher(owner);
    else if (name === PASSAGE_NODE) touchPassage(owner);
    else if (name === 'image') toucherImage(owner);
    else if (name === 'blocSource' || name === 'blocAnalyse') {
      if (ctx?.suggestionSeule === true) return { ok: false, raison: 'bloc_interdit_suggestion' };
      if (name === 'blocSource') toucherBloc(owner);
      else toucherAnalyse(owner);
    }
    return null;
  };

  const verifierAttribut = (nomNoeud: string, cle: string, contenu: any): boolean => {
    const regles = ATTRIBUTS[nomNoeud];
    if (!regles || !Object.prototype.hasOwnProperty.call(regles, cle)) return false;
    // Yjs groups successive values of one key when a client resends its missing edits.
    return Array.isArray(contenu.arr) && contenu.arr.length > 0 && contenu.arr.every((value: unknown) => regles[cle](value));
  };

  for (const s of structs) {
    if (!(s instanceof Y.Item)) continue;
    const contenu: any = s.content;
    const info = infoDe(s);
    const stored = storedStart(doc, s);
    if (stored && !samePosition(info, infoDe(stored))) return { ok: false, raison: 'structure' };
    if (info === 'gc') continue;
    if (!info) return { ok: false, raison: 'parent introuvable' };

    if (contenu instanceof Y.ContentDeleted) {
      // On an attribute, a deleted struct replaces the current value, so it is checked like a deletion.
      const refusal = info.sub === null ? null : touchErasedAttribute(info.pere);
      if (refusal) return refusal;
      continue;
    }

    if (profondeur(s) > PROFONDEUR_MAX) return { ok: false, raison: 'profondeur' };

    if (info.pere === null) {
      const racine = info.racine;
      if (racine === 'meta') {
        if (!(contenu instanceof Y.ContentAny) || info.sub === null || !CLES_META.has(info.sub)) {
          return { ok: false, raison: 'meta' };
        }
        const arr = contenu.arr;
        if (!Array.isArray(arr) || arr.length === 0 || !arr.every((value) => VALEURS_META[info.sub as string](value))) {
          return { ok: false, raison: 'meta' };
        }
        continue;
      }
      if (racine === RACINE_RELECTURE) {
        if (!(contenu instanceof Y.ContentAny) || info.sub === null || !EMPREINTE_RE.test(info.sub)) {
          return { ok: false, raison: 'relecture' };
        }
        const arr = contenu.arr;
        if (!Array.isArray(arr) || arr.length === 0 || arr.some((value) => value !== true)) return { ok: false, raison: 'relecture' };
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
        const connue = MARQUES_SIMPLES.has(cle) || cle === 'link' || cle === 'ia' || cle === 'highlight' || cle === 'neutralisation' || cle === 'source' || cle === 'suggestion';
        if (!connue || !valeurMarqueValide(cle, valeur)) return { ok: false, raison: 'marque' };
        if (cle === 'suggestion') {
          if (valeur !== null && (utilisateur === '' || valeur.auteur !== utilisateur)) return { ok: false, raison: 'suggestion' };
          suggestionsTouchees.set(cleId(info.pere.id), { client: info.pere.id.client, clock: info.pere.id.clock });
        }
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
      if (parentType.nodeName === PASSAGE_NODE) touchPassage(info.pere);
      if (parentType.nodeName === 'image' && info.sub === 'sha256') toucherImage(info.pere);
      if (parentType.nodeName === 'blocSource') {
        if (ctx?.suggestionSeule === true) return { ok: false, raison: 'bloc_interdit_suggestion' };
        toucherBloc(info.pere);
      }
      if (parentType.nodeName === 'blocAnalyse') {
        if (ctx?.suggestionSeule === true) return { ok: false, raison: 'bloc_interdit_suggestion' };
        toucherAnalyse(info.pere);
      }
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
      if (type.nodeName === PASSAGE_NODE) {
        if (info.pere) return { ok: false, raison: 'passage' };
        touchPassage(s);
      }
      if (parentType instanceof Y.XmlElement && parentType.nodeName === PASSAGE_NODE && !PASSAGE_BLOCKS.has(type.nodeName)) {
        return { ok: false, raison: 'passage' };
      }
      const inCallout = parentType instanceof Y.XmlElement && parentType.nodeName === CALLOUT_NODE;
      if (inCallout && !CALLOUT_BLOCKS.has(type.nodeName)) return { ok: false, raison: 'callout' };
      // A callout is itself limited to the root or a passage, so its own blocks count as root blocks.
      if (RACINE_SEULE.has(type.nodeName) && info.pere && !inCallout && !isRootPassage(info.pere)) return { ok: false, raison: 'racine_seule' };
      if (type.nodeName === CALLOUT_NODE) calloutsInUpdate += 1;
      if (type.nodeName === 'image') {
        toucherImage(s);
        imagesDansUpdate += 1;
        if (imagesDansUpdate > IMAGES_MAX) return { ok: false, raison: 'images' };
      }
      if (type.nodeName === 'blocSource') {
        if (ctx?.suggestionSeule === true) return { ok: false, raison: 'bloc_interdit_suggestion' };
        toucherBloc(s);
        blocsDansUpdate += 1;
        if (blocsDansUpdate > BLOCS_UPDATE_MAX) return { ok: false, raison: 'blocs' };
      }
      if (type.nodeName === 'blocAnalyse') {
        if (ctx?.suggestionSeule === true) return { ok: false, raison: 'bloc_interdit_suggestion' };
        toucherAnalyse(s);
        analysesDansUpdate += 1;
        if (analysesDansUpdate > ANALYSES_UPDATE_MAX) return { ok: false, raison: 'analyses' };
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
      if (parentType instanceof Y.XmlElement && parentType.nodeName === PASSAGE_NODE) return { ok: false, raison: 'passage' };
      if (parentType instanceof Y.XmlElement && parentType.nodeName === CALLOUT_NODE) return { ok: false, raison: 'callout' };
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
            if (cleFormat === 'suggestion') suggestionsTouchees.set(cleId(parent._item.id), { client: parent._item.id.client, clock: parent._item.id.clock });
            if (cleFormat === 'neutralisation' || (cleFormat === 'code' && porteUneMarque(parent))) toucherException(parent._item);
            if ((cleFormat === 'code' || cleFormat === 'source') && porteUneSource(parent) && (cleFormat === 'code' || porteUnCode(parent))) {
              liensTouchees.set(cleId(parent._item.id), { client: parent._item.id.client, clock: parent._item.id.clock });
            }
          }
          if (item instanceof Y.Item && item.parentSub !== null && parent instanceof Y.XmlElement && parent._item) {
            if (parent.nodeName === 'mention') toucher(parent._item);
            else if (parent.nodeName === PASSAGE_NODE) touchPassage(parent._item);
            else if (parent.nodeName === 'image') toucherImage(parent._item);
            else if (parent.nodeName === 'blocSource') {
              if (ctx?.suggestionSeule === true) return { ok: false, raison: 'bloc_interdit_suggestion' };
              toucherBloc(parent._item);
            } else if (parent.nodeName === 'blocAnalyse') {
              if (ctx?.suggestionSeule === true) return { ok: false, raison: 'bloc_interdit_suggestion' };
              toucherAnalyse(parent._item);
            }
          }
          clock = item.id.clock + item.length;
        }
      }
    }
  }

  if (contientSuppressions(suppressions)) {
    const protegees = verifierSuppressionsMarquees(doc, octets, utilisateur);
    if (!protegees.ok) return protegees;
  }

  if (calloutsInUpdate > 0) {
    const verdict = checkCalloutCap(doc, octets);
    if (!verdict.ok) return verdict;
  }

  if (mentionsTouchees.size === 0 && imagesTouchees.size === 0 && exceptionsTouchees.size === 0 && liensTouchees.size === 0 && suggestionsTouchees.size === 0 && blocsTouches.size === 0 && analysesTouchees.size === 0 && touchedPassages.size === 0) return { ok: true };
  if (touchedPassages.size > 0 && !arePassagesValidOnClone(doc, octets, touchedPassages)) return { ok: false, raison: 'passage' };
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
  if (blocsTouches.size > 0) {
    const blocs = verifierBlocsSurClone(doc, octets, blocsTouches, dejaDansDoc);
    if (!blocs.ok) return blocs;
    if (blocs.blocs) resultat = { ...resultat, blocs: blocs.blocs };
  }
  if (analysesTouchees.size > 0) {
    const analyses = verifierAnalysesSurClone(doc, octets, analysesTouchees, dejaDansDoc);
    if (!analyses.ok) return analyses;
    if (analyses.analyses) resultat = { ...resultat, analyses: analyses.analyses };
  }
  if (suggestionsTouchees.size > 0) {
    const suggestions = verifierMarquesSuggestionSurClone(doc, octets, suggestionsTouchees, ctx ? { userId: utilisateur, demandeur: minuscule(ctx.demandeurRevue) } : null);
    if (!suggestions.ok) return suggestions;
  }
  if (formatsSource > 0) resultat = { ...resultat, poses: formatsSource };
  if (blocsTouches.size > 0 || analysesTouchees.size > 0) resultat = { ...resultat, blocsTouches: true };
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

// Yjs has no move operation. An identical node deleted by the same update is treated as moved, one for one, and is not verified again.
function movedNodeMatcher(doc: Y.Doc, clone: Y.Doc, nodeName: string, signature: (attrs: Record<string, unknown>) => string): (attrs: Record<string, unknown>) => boolean {
  const removed = new Map<string, number>();
  const visit = (type: any, depth: number): void => {
    if (depth > PROFONDEUR_MAX + 2) return;
    for (let item = type._start; item; item = item.right) {
      if (item.deleted || !(item.content instanceof Y.ContentType)) continue;
      const child: any = item.content.type;
      if (child instanceof Y.XmlElement && child.nodeName === nodeName) {
        const after = elementDe(clone, { client: item.id.client, clock: item.id.clock }, nodeName);
        if (!after || after.item.deleted) {
          const key = signature(attributsVivants(child));
          removed.set(key, (removed.get(key) ?? 0) + 1);
        }
      }
      visit(child, depth + 1);
    }
  };
  for (const root of RACINES) {
    const type: any = doc.share.get(root);
    if (type) visit(type, 0);
  }
  return (attrs) => {
    const key = signature(attrs);
    const left = removed.get(key) ?? 0;
    if (left === 0) return false;
    removed.set(key, left - 1);
    return true;
  };
}

const mentionSignature = (attrs: Record<string, unknown>): string => JSON.stringify(Object.keys(attrs).sort().map((k) => [k, attrs[k]]));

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
    const isMoved = movedNodeMatcher(doc, clone, 'mention', mentionSignature);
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
      if (!isMoved(attrs)) mentions.push(copieMention(attrs));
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

function arePassagesValidOnClone(doc: Y.Doc, update: Uint8Array, touched: Map<string, { client: number; clock: number }>): boolean {
  const clone = new Y.Doc({ gc: false });
  try {
    Y.applyUpdate(clone, Y.encodeStateAsUpdate(doc));
    const pendingBefore = clone.store.pendingStructs !== null || clone.store.pendingDs !== null;
    Y.applyUpdate(clone, update);
    if (!pendingBefore && (clone.store.pendingStructs !== null || clone.store.pendingDs !== null)) return false;
    for (const id of touched.values()) {
      const after = elementDe(clone, id, PASSAGE_NODE);
      if (after && !after.item.deleted && !arePassageAttributesValid(attributsVivants(after.type))) return false;
    }
    return true;
  } catch {
    return false;
  } finally {
    clone.destroy();
  }
}

function countCallouts(doc: Y.Doc): number {
  let total = 0;
  const visit = (type: any, depth: number): void => {
    if (depth > PROFONDEUR_MAX + 2) return;
    for (let item = type._start; item; item = item.right) {
      if (item.deleted || !(item.content instanceof Y.ContentType)) continue;
      const child: any = item.content.type;
      if (child instanceof Y.XmlElement && child.nodeName === CALLOUT_NODE) total += 1;
      visit(child, depth + 1);
    }
  };
  for (const root of RACINES) {
    const type: any = doc.share.get(root);
    if (type) visit(type, 0);
  }
  return total;
}

// The cap applies to the merged document, not to the update alone.
function checkCalloutCap(doc: Y.Doc, update: Uint8Array): ResultatValidation {
  const clone = new Y.Doc({ gc: false });
  try {
    Y.applyUpdate(clone, Y.encodeStateAsUpdate(doc));
    const pendingBefore = clone.store.pendingStructs !== null || clone.store.pendingDs !== null;
    Y.applyUpdate(clone, update);
    if (!pendingBefore && (clone.store.pendingStructs !== null || clone.store.pendingDs !== null)) return { ok: false, raison: 'callout' };
    return countCallouts(clone) > CALLOUTS_MAX ? { ok: false, raison: 'callouts' } : { ok: true };
  } catch {
    return { ok: false, raison: 'callout' };
  } finally {
    clone.destroy();
  }
}

const CLES_BLOC = ['type', 'ref', 'fige', 'empreinte', 'figeLe'];

function signatureBloc(attrs: Record<string, unknown>): string {
  return JSON.stringify(CLES_BLOC.map((k) => [k, attrs[k] === undefined ? '\u0000' : attrs[k]]));
}

function compterBlocs(doc: Y.Doc): number {
  let total = 0;
  const parcourir = (type: any, profondeur: number): void => {
    if (profondeur > PROFONDEUR_MAX + 2) return;
    for (let item = type._start; item; item = item.right) {
      if (item.deleted || !(item.content instanceof Y.ContentType)) continue;
      const enfant: any = item.content.type;
      if (enfant instanceof Y.XmlElement && enfant.nodeName === 'blocSource') total += 1;
      parcourir(enfant, profondeur + 1);
    }
  };
  for (const racine of RACINES) {
    const type: any = doc.share.get(racine);
    if (type) parcourir(type, 0);
  }
  return total;
}

function blocsVivantsParId(doc: Y.Doc): Map<string, Record<string, unknown>> {
  const sortie = new Map<string, Record<string, unknown>>();
  const parcourir = (type: any, profondeur: number): void => {
    if (profondeur > PROFONDEUR_MAX + 2) return;
    for (let item = type._start; item; item = item.right) {
      if (item.deleted || !(item.content instanceof Y.ContentType)) continue;
      const enfant: any = item.content.type;
      if (enfant instanceof Y.XmlElement && enfant.nodeName === 'blocSource') {
        sortie.set(`${item.id.client}:${item.id.clock}`, { ...attributsVivants(enfant) });
      }
      parcourir(enfant, profondeur + 1);
    }
  };
  for (const racine of RACINES) {
    const type: any = doc.share.get(racine);
    if (type) parcourir(type, 0);
  }
  return sortie;
}

const CLES_ANALYSE = ['type', 'instantane', 'empreinte', 'releveLe'];

function signatureAnalyse(attrs: Record<string, unknown>): string {
  return JSON.stringify(CLES_ANALYSE.map((k) => [k, attrs[k] === undefined ? '\u0000' : attrs[k]]));
}

function analysesVivantesParId(doc: Y.Doc): Map<string, Record<string, unknown>> {
  const sortie = new Map<string, Record<string, unknown>>();
  const parcourir = (type: any, profondeur: number): void => {
    if (profondeur > PROFONDEUR_MAX + 2) return;
    for (let item = type._start; item; item = item.right) {
      if (item.deleted || !(item.content instanceof Y.ContentType)) continue;
      const enfant: any = item.content.type;
      if (enfant instanceof Y.XmlElement && enfant.nodeName === 'blocAnalyse') {
        sortie.set(`${item.id.client}:${item.id.clock}`, { ...attributsVivants(enfant) });
      }
      parcourir(enfant, profondeur + 1);
    }
  };
  for (const racine of RACINES) {
    const type: any = doc.share.get(racine);
    if (type) parcourir(type, 0);
  }
  return sortie;
}

export function blocsFusionnesValides(doc: Y.Doc, octets: Uint8Array, nouveaux = false): boolean {
  const clone = new Y.Doc({ gc: false });
  try {
    const avant = blocsVivantsParId(doc);
    const avantAnalyses = analysesVivantesParId(doc);
    if (avant.size === 0 && avantAnalyses.size === 0 && !nouveaux) return true;
    Y.applyUpdate(clone, Y.encodeStateAsUpdate(doc));
    const enAttenteAvant = clone.store.pendingStructs !== null || clone.store.pendingDs !== null;
    Y.applyUpdate(clone, octets);
    if (!enAttenteAvant && (clone.store.pendingStructs !== null || clone.store.pendingDs !== null)) return false;
    for (const [cle, attrs] of blocsVivantsParId(clone)) {
      const ancien = avant.get(cle);
      if (ancien && signatureBloc(ancien) === signatureBloc(attrs)) continue;
      if (!blocValide(attrs) || empreinteDe(attrs.fige) !== attrs.empreinte) return false;
    }
    const apresAnalyses = analysesVivantesParId(clone);
    let analysesModifiees = false;
    for (const [cle, attrs] of apresAnalyses) {
      const ancien = avantAnalyses.get(cle);
      if (ancien && signatureAnalyse(ancien) === signatureAnalyse(attrs)) continue;
      analysesModifiees = true;
      if (!blocAnalyseValide(attrs)) return false;
    }
    if (analysesModifiees && apresAnalyses.size > ANALYSES_DOC_MAX) return false;
    return true;
  } catch {
    return false;
  } finally {
    clone.destroy();
  }
}

function verifierBlocsSurClone(
  doc: Y.Doc,
  octets: Uint8Array,
  touchees: Map<string, { client: number; clock: number }>,
  dejaDansDoc: (id: { client: number; clock: number }) => boolean,
): ResultatValidation {
  const avant = new Map<string, string | null>();
  for (const [cle, id] of touchees) {
    const e = dejaDansDoc(id) ? elementDe(doc, id, 'blocSource') : null;
    avant.set(cle, e && !e.item.deleted ? signatureBloc(attributsVivants(e.type)) : null);
  }
  const clone = new Y.Doc({ gc: false });
  const blocs: BlocSource[] = [];
  try {
    Y.applyUpdate(clone, Y.encodeStateAsUpdate(doc));
    const enAttenteAvant = clone.store.pendingStructs !== null || clone.store.pendingDs !== null;
    Y.applyUpdate(clone, octets);
    if (!enAttenteAvant && (clone.store.pendingStructs !== null || clone.store.pendingDs !== null)) {
      return { ok: false, raison: 'bloc' };
    }
    const isMoved = movedNodeMatcher(doc, clone, 'blocSource', signatureBloc);
    for (const [cle, id] of touchees) {
      const apres = elementDe(clone, id, 'blocSource');
      if (!apres || apres.item.deleted) continue;
      const attrs = attributsVivants(apres.type);
      const signature = signatureBloc(attrs);
      if (avant.get(cle) === signature) continue;
      if (!blocValide(attrs)) return { ok: false, raison: 'bloc' };
      if (empreinteDe(attrs.fige) !== attrs.empreinte) return { ok: false, raison: 'bloc_fige_invalide' };
      if (!isMoved(attrs)) blocs.push(copieBloc(attrs));
    }
    if (blocs.length > BLOCS_UPDATE_MAX) return { ok: false, raison: 'blocs' };
    if (blocs.length > 0 && compterBlocs(clone) > BLOCS_DOC_MAX) return { ok: false, raison: 'blocs' };
  } catch {
    return { ok: false, raison: 'bloc' };
  } finally {
    clone.destroy();
  }
  return blocs.length === 0 ? { ok: true } : { ok: true, blocs };
}

function verifierAnalysesSurClone(
  doc: Y.Doc,
  octets: Uint8Array,
  touchees: Map<string, { client: number; clock: number }>,
  dejaDansDoc: (id: { client: number; clock: number }) => boolean,
): ResultatValidation {
  const avant = new Map<string, string | null>();
  for (const [cle, id] of touchees) {
    const e = dejaDansDoc(id) ? elementDe(doc, id, 'blocAnalyse') : null;
    avant.set(cle, e && !e.item.deleted ? signatureAnalyse(attributsVivants(e.type)) : null);
  }
  const clone = new Y.Doc({ gc: false });
  const analyses: BlocAnalyse[] = [];
  try {
    Y.applyUpdate(clone, Y.encodeStateAsUpdate(doc));
    const enAttenteAvant = clone.store.pendingStructs !== null || clone.store.pendingDs !== null;
    Y.applyUpdate(clone, octets);
    if (!enAttenteAvant && (clone.store.pendingStructs !== null || clone.store.pendingDs !== null)) {
      return { ok: false, raison: 'analyse' };
    }
    for (const [cle, id] of touchees) {
      const apres = elementDe(clone, id, 'blocAnalyse');
      if (!apres || apres.item.deleted) continue;
      const attrs = attributsVivants(apres.type);
      if (avant.get(cle) === signatureAnalyse(attrs)) continue;
      if (!blocAnalyseValide(attrs)) return { ok: false, raison: 'analyse' };
      analyses.push(copieBlocAnalyse(attrs));
    }
    if (analyses.length > ANALYSES_UPDATE_MAX) return { ok: false, raison: 'analyses' };
    if (analyses.length > 0 && analysesVivantesParId(clone).size > ANALYSES_DOC_MAX) return { ok: false, raison: 'analyses' };
  } catch {
    return { ok: false, raison: 'analyse' };
  } finally {
    clone.destroy();
  }
  return analyses.length === 0 ? { ok: true } : { ok: true, analyses };
}

function contientSuppressions(suppressions: Map<number, { clock: number; len: number }[]>): boolean {
  for (const plages of suppressions.values()) if (plages.length > 0) return true;
  return false;
}

type PlageMarquee = { client: number; clock: number; len: number };

function plagesMarqueesParAutrui(doc: Y.Doc, utilisateur: string): PlageMarquee[] | null {
  const plages: PlageMarquee[] = [];
  let invalide = false;
  const parcourir = (parent: any, profondeur: number): void => {
    if (invalide) return;
    if (profondeur > PROFONDEUR_MAX + 2) { invalide = true; return; }
    for (const enfant of parent.toArray() as any[]) {
      if (invalide) return;
      if (enfant instanceof Y.XmlText) {
        let marque: any = null;
        for (let item: any = (enfant as any)._start; item; item = item.right) {
          if (item.deleted) continue;
          const contenu = item.content;
          if (contenu instanceof Y.ContentFormat) {
            if ((contenu as any).key === 'suggestion') marque = (contenu as any).value;
          } else if (contenu instanceof Y.ContentString && marque !== null && typeof marque === 'object') {
            const auteur = typeof marque.auteur === 'string' ? marque.auteur.toLowerCase() : '';
            if (auteur !== utilisateur || utilisateur === '') {
              plages.push({ client: item.id.client, clock: item.id.clock, len: (contenu as any).str.length });
              if (plages.length > TEXTE_COTE_MAX) { invalide = true; return; }
            }
          }
        }
      } else if (enfant instanceof Y.XmlElement) {
        parcourir(enfant, profondeur + 1);
      }
    }
  };
  for (const racine of RACINES) parcourir(doc.getXmlFragment(racine), 0);
  return invalide ? null : plages;
}

function verifierSuppressionsMarquees(doc: Y.Doc, octets: Uint8Array, utilisateur: string): ResultatValidation {
  const refus: ResultatValidation = { ok: false, raison: 'suggestion' };
  const plages = plagesMarqueesParAutrui(doc, utilisateur);
  if (plages === null) return refus;
  if (plages.length === 0) return { ok: true };
  const clone = new Y.Doc({ gc: false });
  try {
    Y.applyUpdate(clone, Y.encodeStateAsUpdate(doc));
    Y.applyUpdate(clone, octets);
    for (const plage of plages) {
      for (let clock = plage.clock; clock < plage.clock + plage.len; ) {
        const item: any = Y.getItem(clone.store, Y.createID(plage.client, clock));
        if (!(item instanceof Y.Item)) return refus;
        if (item.deleted) return refus;
        clock = item.id.clock + item.length;
      }
    }
  } catch {
    return refus;
  } finally {
    clone.destroy();
  }
  return { ok: true };
}

function tailleTexte(doc: Y.Doc): number {
  let total = 0;
  let depasse = false;
  const parcourir = (parent: any, profondeur: number): void => {
    if (depasse) return;
    if (profondeur > PROFONDEUR_MAX + 2) { depasse = true; return; }
    for (const enfant of parent.toArray() as any[]) {
      if (enfant instanceof Y.XmlText) {
        total += enfant.length;
        if (total > TEXTE_COTE_MAX) { depasse = true; return; }
      } else if (enfant instanceof Y.XmlElement) {
        parcourir(enfant, profondeur + 1);
      }
      if (depasse) return;
    }
  };
  for (const racine of RACINES) parcourir(doc.getXmlFragment(racine), 0);
  return depasse ? TEXTE_COTE_MAX + 1 : total;
}

type CarSuggestion = { id: string; sg: string };

function suggestionsParCar(type: Y.XmlText): CarSuggestion[] {
  const sortie: CarSuggestion[] = [];
  const courant = new Map<string, unknown>();
  for (let item: any = (type as any)._start; item; item = item.right) {
    if (item.deleted) continue;
    const contenu = item.content;
    if (contenu instanceof Y.ContentFormat) {
      const valeur = (contenu as any).value;
      if (valeur === null) courant.delete((contenu as any).key);
      else courant.set((contenu as any).key, valeur);
    } else if (contenu instanceof Y.ContentString) {
      const sg = courant.has('suggestion') ? JSON.stringify(courant.get('suggestion')) : '';
      const chaine: string = (contenu as any).str;
      for (let i = 0; i < chaine.length; i += 1) sortie.push({ id: `${item.id.client}:${item.id.clock + i}`, sg });
    }
  }
  return sortie;
}

function signaturesParId(doc: Y.Doc): Map<string, Set<string>> | null {
  const sortie = new Map<string, Set<string>>();
  let invalide = false;
  let total = 0;
  const parcourir = (parent: any, profondeur: number): void => {
    if (invalide) return;
    if (profondeur > PROFONDEUR_MAX + 2) { invalide = true; return; }
    for (const enfant of parent.toArray() as any[]) {
      if (invalide) return;
      if (enfant instanceof Y.XmlText) {
        let marque: any = null;
        for (let item: any = (enfant as any)._start; item; item = item.right) {
          if (item.deleted) continue;
          const contenu = item.content;
          if (contenu instanceof Y.ContentFormat) {
            if ((contenu as any).key === 'suggestion') marque = (contenu as any).value;
          } else if (contenu instanceof Y.ContentString && marque !== null && typeof marque === 'object') {
            total += (contenu as any).str.length;
            if (total > SUGGESTION_CARS_MAX) { invalide = true; return; }
            if (typeof marque.id !== 'string') continue;
            const signature = `${String(marque.t)}|${typeof marque.auteur === 'string' ? marque.auteur.toLowerCase() : ''}`;
            const ensemble = sortie.get(marque.id) ?? new Set<string>();
            ensemble.add(signature);
            sortie.set(marque.id, ensemble);
          }
        }
      } else if (enfant instanceof Y.XmlElement) {
        parcourir(enfant, profondeur + 1);
      }
    }
  };
  for (const racine of RACINES) parcourir(doc.getXmlFragment(racine), 0);
  return invalide ? null : sortie;
}

function collisionIdSuggestion(avant: Y.Doc, apres: Y.Doc): boolean {
  const apresIds = signaturesParId(apres);
  if (apresIds === null) return true;
  let suspects = false;
  for (const ensemble of apresIds.values()) if (ensemble.size > 1) { suspects = true; break; }
  if (!suspects) return false;
  const avantIds = signaturesParId(avant);
  if (avantIds === null) return true;
  for (const [id, ensemble] of apresIds) {
    if (ensemble.size < 2) continue;
    const ancien = avantIds.get(id);
    if (!ancien) return true;
    for (const signature of ensemble) if (!ancien.has(signature)) return true;
  }
  return false;
}

function verifierMarquesSuggestionSurClone(
  doc: Y.Doc,
  octets: Uint8Array,
  touchees: Map<string, { client: number; clock: number }>,
  acteur: { userId: string; demandeur: string } | null,
): ResultatValidation {
  const avant = new Map<string, Map<string, string>>();
  let total = 0;
  for (const [cle, id] of touchees) {
    const t = Y.getState(doc.store, id.client) > id.clock ? texteDe(doc, id) : null;
    const m = new Map<string, string>();
    if (t) {
      for (const c of suggestionsParCar(t)) m.set(c.id, c.sg);
      total += m.size;
      if (total > SUGGESTION_CARS_MAX) return { ok: false, raison: 'suggestion' };
    }
    avant.set(cle, m);
  }
  const clone = new Y.Doc({ gc: false });
  try {
    Y.applyUpdate(clone, Y.encodeStateAsUpdate(doc));
    const enAttenteAvant = clone.store.pendingStructs !== null || clone.store.pendingDs !== null;
    Y.applyUpdate(clone, octets);
    if (!enAttenteAvant && (clone.store.pendingStructs !== null || clone.store.pendingDs !== null)) {
      return { ok: false, raison: 'suggestion' };
    }
    if (collisionIdSuggestion(doc, clone)) return { ok: false, raison: 'suggestion' };
    for (const [cle, id] of touchees) {
      const t = texteDe(clone, id);
      if (!t) continue;
      const anciens = avant.get(cle) ?? new Map<string, string>();
      for (const c of suggestionsParCar(t)) {
        const ancien = anciens.get(c.id);
        if (ancien === undefined || ancien === c.sg) continue;
        if (ancien === '') continue;
        if (!acteur || acteur.userId === '') return { ok: false, raison: 'suggestion' };
        let auteur = '';
        try { auteur = String(JSON.parse(ancien).auteur ?? '').toLowerCase(); } catch { auteur = ''; }
        if (acteur.userId !== auteur && (acteur.demandeur === '' || acteur.userId !== acteur.demandeur)) {
          return { ok: false, raison: 'suggestion' };
        }
      }
    }
  } catch {
    return { ok: false, raison: 'suggestion' };
  } finally {
    clone.destroy();
  }
  return { ok: true };
}

type CarPlat = { c: string; autres: string; sg: string };
type LectureSection = { tokens: string[]; textes: CarPlat[][]; total: number; invalide: boolean };

function triee(valeur: unknown): string {
  if (valeur === null || typeof valeur !== 'object') return JSON.stringify(valeur) ?? 'null';
  if (Array.isArray(valeur)) return `[${valeur.map(triee).join(',')}]`;
  const o = valeur as Record<string, unknown>;
  return `{${Object.keys(o).sort().map((k) => `${JSON.stringify(k)}:${triee(o[k])}`).join(',')}}`;
}

function ajoutPropre(sg: unknown, utilisateur: string): boolean {
  return sg !== null && typeof sg === 'object' && (sg as any).t === 'ajout' && typeof (sg as any).auteur === 'string' && (sg as any).auteur.toLowerCase() === utilisateur;
}

function retraitPropreOuVide(sg: string, utilisateur: string): boolean {
  if (sg === '') return true;
  try {
    const v = JSON.parse(sg);
    return v !== null && typeof v === 'object' && v.t === 'retrait' && typeof v.auteur === 'string' && v.auteur.toLowerCase() === utilisateur;
  } catch {
    return false;
  }
}

function lireSections(doc: Y.Doc, utilisateur: string): LectureSection {
  const lecture: LectureSection = { tokens: [], textes: [], total: 0, invalide: false };
  const parcourir = (parent: any, profondeur: number): void => {
    if (profondeur > PROFONDEUR_MAX + 2) { lecture.invalide = true; return; }
    for (const enfant of parent.toArray() as any[]) {
      if (lecture.invalide) return;
      if (enfant instanceof Y.XmlText) {
        const originaux: CarPlat[] = [];
        for (const op of enfant.toDelta() as { insert?: unknown; attributes?: Record<string, any> }[]) {
          const attrs = op.attributes ?? {};
          const sgBrut = attrs.suggestion;
          const sansSg: Record<string, unknown> = {};
          for (const k of Object.keys(attrs)) if (k !== 'suggestion') sansSg[k] = attrs[k];
          const chaine = typeof op.insert === 'string' ? op.insert : '\u0000objet';
          if (ajoutPropre(sgBrut, utilisateur)) {
            const autres = Object.keys(sansSg);
            if (typeof op.insert !== 'string' || !autres.every((k) => MARQUES_SIMPLES.has(k) && objetSimple(sansSg[k]) && Object.keys(sansSg[k] as object).length === 0)) {
              lecture.invalide = true;
              return;
            }
            lecture.total += chaine.length;
            continue;
          }
          const autres = triee(sansSg);
          const sg = sgBrut === undefined || sgBrut === null ? '' : triee(sgBrut);
          for (let i = 0; i < chaine.length; i += 1) originaux.push({ c: chaine[i], autres, sg });
          lecture.total += chaine.length;
        }
        if (lecture.total > TEXTE_COTE_MAX) { lecture.invalide = true; return; }
        if (originaux.length > 0) {
          lecture.tokens.push('T');
          lecture.textes.push(originaux);
        }
      } else if (enfant instanceof Y.XmlElement) {
        lecture.tokens.push(`<${enfant.nodeName}${triee(enfant.getAttributes())}`);
        parcourir(enfant, profondeur + 1);
        lecture.tokens.push('>');
      } else {
        lecture.tokens.push('?');
      }
    }
  };
  for (const racine of RACINES) {
    lecture.tokens.push(`#${racine}`);
    parcourir(doc.getXmlFragment(racine), 0);
    if (lecture.invalide) break;
  }
  return lecture;
}

function etatAnnexe(doc: Y.Doc): string {
  const ignorees = Array.from(doc.getMap(RACINE_RELECTURE).keys()).sort();
  return triee({ meta: doc.getMap('meta').toJSON(), ignorees });
}

function verifierSuggestionSeule(doc: Y.Doc, octets: Uint8Array, utilisateur: string): ResultatValidation {
  const refus: ResultatValidation = { ok: false, raison: 'suggestion' };
  if (utilisateur === '') return refus;
  if (tailleTexte(doc) > TEXTE_COTE_MAX) return refus;
  const clone = new Y.Doc({ gc: false });
  try {
    Y.applyUpdate(clone, Y.encodeStateAsUpdate(doc));
    const enAttenteAvant = clone.store.pendingStructs !== null || clone.store.pendingDs !== null;
    const ancien = lireSections(clone, utilisateur);
    const annexeAvant = etatAnnexe(clone);
    Y.applyUpdate(clone, octets);
    if (!enAttenteAvant && (clone.store.pendingStructs !== null || clone.store.pendingDs !== null)) return refus;
    if (tailleTexte(clone) > TEXTE_COTE_MAX) return refus;
    const nouveau = lireSections(clone, utilisateur);
    if (ancien.invalide || nouveau.invalide) return refus;
    if (ancien.total + nouveau.total > 2 * TEXTE_COTE_MAX) return refus;
    if (etatAnnexe(clone) !== annexeAvant) return refus;
    if (ancien.tokens.length !== nouveau.tokens.length || ancien.textes.length !== nouveau.textes.length) return refus;
    for (let i = 0; i < ancien.tokens.length; i += 1) if (ancien.tokens[i] !== nouveau.tokens[i]) return refus;
    for (let i = 0; i < ancien.textes.length; i += 1) {
      const a = ancien.textes[i];
      const n = nouveau.textes[i];
      if (a.length !== n.length) return refus;
      for (let j = 0; j < a.length; j += 1) {
        if (a[j].c !== n[j].c || a[j].autres !== n[j].autres) return refus;
        if (a[j].sg !== n[j].sg && !(retraitPropreOuVide(a[j].sg, utilisateur) && retraitPropreOuVide(n[j].sg, utilisateur))) return refus;
      }
    }
  } catch {
    return refus;
  } finally {
    clone.destroy();
  }
  return { ok: true };
}
