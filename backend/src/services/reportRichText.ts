import * as Y from 'yjs';
import { mentionValide, assainirLibelle, CHEMIN_OCTETS_MAX } from './reportMentionsModele';
import type { TypeMention } from './reportMentionsModele';
import { liensValides, refsDe } from './reportLiensModele';
import type { Ref } from './reportLiensModele';
import { blocValide, copieBloc } from './reportBlocsModele';
import type { BlocSource } from './reportBlocsModele';
import { blocAnalyseValide, copieBlocAnalyse } from './reportAnalysesModele';
import type { BlocAnalyse } from './reportAnalysesModele';
import { PASSAGE_NODE, REMOVED_PASSAGE_NODE } from './reportAudienceModel';
import { CALLOUT_NODE, cleanLabel, isCalloutTone } from './reportCallouts';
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

const PROFONDEUR_MAX = 8;
const BLOCS_MAX = 2000;
const COLONNES_MAX = 20;
const LEGENDE_MAX = 300;
const NOTE_MAX = 1000;
const LIGNES_MAX = 500;
const CARACTERES_MAX = 20000;
const MODELE_MAX = 64;
const ID_SUGGESTION_RE = /^[0-9a-f]{16}$/;
const MARQUES = ['bold', 'italic', 'underline', 'strike', 'code'] as const;

export const INVISIBLES_RE = new RegExp('[\\u0000-\\u001F\\u007F-\\u009F\\u200B-\\u200F\\u202A-\\u202E\\u2066-\\u2069\\uFEFF]', 'g');
const INVISIBLES_CODE_RE = new RegExp('[\\u0000-\\u0008\\u000B-\\u001F\\u007F-\\u009F\\u200B-\\u200F\\u202A-\\u202E\\u2066-\\u2069\\uFEFF]', 'g');
const INTERDITS_RE = new RegExp('[\\u0000-\\u0020\\u007f-\\u00a0\\u1680\\u180e\\u2000-\\u200f\\u2028-\\u202f\\u205f-\\u2064\\u3000\\ufeff]');
const ABSOLU_RE = /^https?:\/\/[^/\\]/i;

const EXCEPTION_VALEUR_MAX = 2048;
const EXCEPTION_RAISON_MIN = 3;
const EXCEPTION_RAISON_MAX = 300;
const EXCEPTION_RAISON_INTERDITS_RE = new RegExp('[\\u0000-\\u001F\\u007F-\\u009F]');
const EXCEPTIONS_LUES_MAX = 200;
const VERDICTS_MEMO_MAX = 1000;
const verdictsExceptions = new Map<string, boolean>();

function exceptionValideMemo(v: unknown): v is { valeur: string; raison: string } {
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

const LIEN_RE = /\[([^\]\n]*)\]\(([^)\s]+)\)/g;

function spansDepuisTexte(texte: string): Span[] {
  const spans: Span[] = [];
  const ajouter = (t: string, extra: Partial<Span> = {}) => {
    if (!t) return;
    const dernier = spans[spans.length - 1];
    if (!extra.link && dernier && !dernier.link) dernier.text += t;
    else spans.push({ text: t, ...extra });
  };
  let curseur = 0;
  LIEN_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = LIEN_RE.exec(texte)) !== null) {
    if (!lienAutorise(m[2]) || !m[1]) continue;
    ajouter(texte.slice(curseur, m.index));
    ajouter(m[1], { link: m[2] });
    curseur = m.index + m[0].length;
  }
  ajouter(texte.slice(curseur));
  return spans;
}

function spansDepuisLignes(lignes: string[]): Span[] {
  const spans: Span[] = [];
  lignes.forEach((ligne, i) => {
    if (i > 0) spans.push({ text: '\n' });
    spans.push(...spansDepuisTexte(ligne));
  });
  return spans;
}

const TITRE_RE = /^(#{1,3}) +(.*)$/;
const PUCE_RE = /^[-*] +(.*)$/;
const NUM_RE = /^\d+[.)] +(.*)$/;
const CITATION_RE = /^> ?(.*)$/;
const CLOTURE_RE = /^```/;

function debutDeBloc(ligne: string): boolean {
  return CLOTURE_RE.test(ligne) || TITRE_RE.test(ligne) || PUCE_RE.test(ligne) || NUM_RE.test(ligne) || CITATION_RE.test(ligne);
}

export function texteVersBlocs(texte: string): Bloc[] {
  const lignes = String(texte ?? '').replace(/\r\n?/g, '\n').split('\n');
  const blocs: Bloc[] = [];
  let i = 0;
  while (i < lignes.length) {
    const ligne = lignes[i];
    if (!ligne.trim()) {
      i += 1;
      continue;
    }
    if (CLOTURE_RE.test(ligne)) {
      const corps: string[] = [];
      i += 1;
      while (i < lignes.length && !CLOTURE_RE.test(lignes[i])) {
        corps.push(lignes[i]);
        i += 1;
      }
      i += 1;
      blocs.push({ type: 'codeBlock', text: corps.join('\n') });
      continue;
    }
    const titre = TITRE_RE.exec(ligne);
    if (titre) {
      blocs.push({ type: 'heading', level: titre[1].length as 1 | 2 | 3, spans: spansDepuisTexte(titre[2]) });
      i += 1;
      continue;
    }
    const puce = PUCE_RE.exec(ligne);
    const num = NUM_RE.exec(ligne);
    if (puce || num) {
      const motif = puce ? PUCE_RE : NUM_RE;
      const items: Bloc[][] = [];
      while (i < lignes.length) {
        const mm = motif.exec(lignes[i]);
        if (!mm) break;
        items.push([{ type: 'paragraph', spans: spansDepuisTexte(mm[1]) }]);
        i += 1;
      }
      blocs.push({ type: puce ? 'bulletList' : 'orderedList', items });
      continue;
    }
    if (CITATION_RE.test(ligne)) {
      const interieur: string[] = [];
      while (i < lignes.length) {
        const mm = CITATION_RE.exec(lignes[i]);
        if (!mm) break;
        interieur.push(mm[1]);
        i += 1;
      }
      blocs.push({ type: 'blockquote', blocs: texteVersBlocs(interieur.join('\n')) });
      continue;
    }
    const para: string[] = [];
    while (i < lignes.length && lignes[i].trim() && (para.length === 0 || !debutDeBloc(lignes[i]))) {
      para.push(lignes[i]);
      i += 1;
    }
    blocs.push({ type: 'paragraph', spans: spansDepuisLignes(para) });
  }
  return blocs;
}

type Parent = Y.XmlFragment | Y.XmlElement;

function ajouterElement(parent: Parent, nom: string, attributs?: Record<string, unknown>): Y.XmlElement {
  const el = new Y.XmlElement(nom);
  parent.insert(parent.length, [el]);
  if (attributs) for (const [k, v] of Object.entries(attributs)) (el as Y.XmlElement<any>).setAttribute(k, v);
  return el;
}

function couleurValide(v: unknown): v is number {
  return typeof v === 'number' && Number.isInteger(v) && v >= 0 && v < COULEURS_PALETTE;
}

function legendeValide(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const nette = v.replace(INVISIBLES_RE, '').trim().slice(0, LEGENDE_MAX);
  return nette ? nette : null;
}

const SHA256_IMAGE_RE = /^[0-9a-f]{64}$/;

function attributsImage(sha256: unknown, largeur: unknown, alignement: unknown, legende: unknown): Record<string, string | number> | null {
  if (typeof sha256 !== 'string' || !SHA256_IMAGE_RE.test(sha256)) return null;
  const attributs: Record<string, string | number> = { sha256 };
  if (typeof largeur === 'number' && Number.isInteger(largeur) && largeur >= 10 && largeur <= 100) attributs.largeur = largeur;
  if (alignement === 'gauche' || alignement === 'droite') attributs.alignement = alignement;
  const nette = legendeValide(legende);
  if (nette) attributs.legende = nette;
  return attributs;
}

function noteLue(v: unknown): string | null {
  if (typeof v !== 'string' || v.length === 0 || v.length > NOTE_MAX) return null;
  const nette = v.replace(INVISIBLES_RE, '');
  return nette ? nette : null;
}

function noteEcrite(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const nette = v.replace(INVISIBLES_RE, '');
  return nette && nette.length <= NOTE_MAX ? nette : null;
}

function alignementValide(v: unknown): v is Alignement {
  return typeof v === 'string' && (ALIGNEMENTS as readonly string[]).includes(v);
}

function formatSpan(span: Span): Record<string, unknown> {
  const attrs: Record<string, unknown> = {};
  for (const marque of MARQUES) if (span[marque]) attrs[marque] = {};
  if (span.superscript) attrs.superscript = {};
  else if (span.subscript) attrs.subscript = {};
  if (couleurValide(span.highlight)) attrs.highlight = { couleur: span.highlight };
  if (typeof span.link === 'string' && lienAutorise(span.link)) attrs.link = { href: span.link };
  if (!span.code && exceptionValide(span.neutralisation)) attrs.neutralisation = { valeur: span.neutralisation.valeur, raison: span.neutralisation.raison };
  if (!span.code && Array.isArray(span.sources) && liensValides({ refs: span.sources })) attrs.source = { refs: refsDe({ refs: span.sources }) };
  if (typeof span.ia === 'string') attrs.ia = { modele: span.ia };
  return attrs;
}

function ecrireMention(parent: Y.XmlElement, span: Span): boolean {
  const m = span.mention;
  if (!m || typeof m !== 'object') return false;
  const candidate = { type: m.type, id: m.id, libelle: span.text, ...(m.empreinte !== undefined ? { empreinte: m.empreinte } : {}) };
  if (!mentionValide(candidate)) return false;
  const el = new Y.XmlElement('mention');
  parent.insert(parent.length, [el]);
  for (const [k, v] of Object.entries(candidate)) (el as Y.XmlElement<any>).setAttribute(k, v as string);
  return true;
}

function ecrireSpans(parent: Y.XmlElement, spans: Span[], avecNotes = true): void {
  for (const span of spans) {
    if (span.note !== undefined) {
      const texte = avecNotes ? noteEcrite(span.note) : null;
      if (texte) ajouterElement(parent, 'footnote', { texte });
      continue;
    }
    if (span.mention && ecrireMention(parent, span)) continue;
    const morceaux = String(span.text ?? '').split('\n');
    morceaux.forEach((morceau, index) => {
      if (index > 0) ajouterElement(parent, 'hardBreak');
      if (!morceau) return;
      const t = new Y.XmlText();
      parent.insert(parent.length, [t]);
      t.insert(0, morceau, formatSpan(span));
    });
  }
}

function ecrireListe(parent: Parent, blocs: Bloc[][], nom: string): void {
  for (const bloc of blocs) {
    const item = ajouterElement(parent, nom);
    ecrireBlocsDans(item, bloc);
  }
}

function ecrireBlocsDans(parent: Parent, blocs: Bloc[]): void {
  for (const b of blocs) {
    switch (b.type) {
      case 'paragraph': {
        const attributs: Record<string, string> = {};
        if (b.nature && NATURES.includes(b.nature)) attributs.nature = b.nature;
        if (b.confiance && CONFIANCES.includes(b.confiance)) attributs.confiance = b.confiance;
        if (alignementValide(b.alignement)) attributs.alignement = b.alignement;
        ecrireSpans(ajouterElement(parent, 'paragraph', attributs), b.spans);
        break;
      }
      case 'heading': {
        const attributs: Record<string, string | number> = { level: b.level };
        if (alignementValide(b.alignement)) attributs.alignement = b.alignement;
        ecrireSpans(ajouterElement(parent, 'heading', attributs), b.spans, false);
        break;
      }
      case 'pageBreak':
        ajouterElement(parent, 'pageBreak');
        break;
      case 'image': {
        if (!(parent instanceof Y.XmlFragment)) break;
        const attributs = attributsImage(b.sha256, b.largeur, b.alignement, b.legende);
        if (attributs) ajouterElement(parent, 'image', attributs);
        break;
      }
      case 'blocSource': {
        if (!(parent instanceof Y.XmlFragment) || !blocValide(b.bloc)) break;
        const el = ajouterElement(parent, 'blocSource');
        const copie = copieBloc(b.bloc);
        for (const [k, v] of Object.entries(copie)) (el as Y.XmlElement<any>).setAttribute(k, v as any);
        break;
      }
      case 'blocAnalyse': {
        if (!(parent instanceof Y.XmlFragment) || !blocAnalyseValide(b.analyse)) break;
        const el = ajouterElement(parent, 'blocAnalyse');
        const copie = copieBlocAnalyse(b.analyse);
        for (const [k, v] of Object.entries(copie)) (el as Y.XmlElement<any>).setAttribute(k, v as any);
        break;
      }
      case 'bulletList':
      case 'orderedList':
        ecrireListe(ajouterElement(parent, b.type), b.items, 'listItem');
        break;
      case 'taskList': {
        const liste = ajouterElement(parent, 'taskList');
        for (const it of b.items) {
          const item = ajouterElement(liste, 'taskItem', { checked: it.checked });
          ecrireBlocsDans(item, it.blocs);
        }
        break;
      }
      case 'blockquote':
        ecrireBlocsDans(ajouterElement(parent, 'blockquote'), b.blocs);
        break;
      case 'callout': {
        if (parent instanceof Y.XmlElement) break;
        ecrireBlocsDans(ajouterElement(parent, CALLOUT_NODE, { title: cleanLabel(b.title), tone: isCalloutTone(b.tone) ? b.tone : 'neutral' }), b.blocs);
        break;
      }
      case 'codeBlock': {
        const code = ajouterElement(parent, 'codeBlock');
        if (b.text) {
          const t = new Y.XmlText();
          code.insert(0, [t]);
          t.insert(0, b.text);
        }
        break;
      }
      case 'table': {
        const legende = legendeValide(b.legende);
        const table = ajouterElement(parent, 'table', legende ? { legende } : undefined);
        const largeurs = Array.isArray(b.largeurs) ? b.largeurs : [];
        for (const row of b.rows) {
          const tr = ajouterElement(table, 'tableRow');
          let colonne = 0;
          row.cells.forEach((cell, i) => {
            const attrs: Record<string, unknown> = {};
            const portee = Array.isArray(row.portees) && Number.isInteger(row.portees[i]) && row.portees[i] > 1 ? Math.min(row.portees[i], COLONNES_MAX) : 1;
            if (portee > 1) attrs.colspan = portee;
            const fond = Array.isArray(row.fonds) ? row.fonds[i] : null;
            if (couleurValide(fond)) attrs.fond = fond;
            const largeursCellule = largeurs.slice(colonne, colonne + portee);
            if (largeursCellule.length === portee && largeursCellule.some((x) => Number.isInteger(x) && x > 0)) {
              attrs.colwidth = largeursCellule.map((x) => (Number.isInteger(x) && x > 0 && x <= 10000 ? x : 0));
            }
            colonne += portee;
            const td = ajouterElement(tr, row.header ? 'tableHeader' : 'tableCell', attrs);
            ecrireSpans(ajouterElement(td, 'paragraph'), cell);
          });
        }
        break;
      }
      default:
        break;
    }
  }
}

export function ecrireBlocs(fragment: Y.XmlFragment, blocs: Bloc[]): void {
  const faire = () => {
    if (fragment.length > 0) fragment.delete(0, fragment.length);
    ecrireBlocsDans(fragment, blocs);
  };
  if (fragment.doc) fragment.doc.transact(faire);
  else faire();
}

type Etat = { blocs: number; caracteres: number; tronque: boolean; exceptions: number };

function prendre(etat: Etat, texte: string): string {
  if (etat.tronque) return '';
  const reste = CARACTERES_MAX - etat.caracteres;
  if (texte.length > reste) {
    etat.tronque = true;
    etat.caracteres = CARACTERES_MAX;
    return texte.slice(0, Math.max(0, reste));
  }
  etat.caracteres += texte.length;
  return texte;
}

function compter(etat: Etat): boolean {
  if (etat.blocs >= BLOCS_MAX) {
    etat.tronque = true;
    return false;
  }
  etat.blocs += 1;
  return true;
}

function attributsDe(noeud: Y.XmlElement): Record<string, unknown> {
  try {
    return noeud.getAttributes() as Record<string, unknown>;
  } catch {
    return {};
  }
}

function marquesDe(attributs: Record<string, any> | undefined, etat: Etat): Omit<Span, 'text'> {
  const marques: Omit<Span, 'text'> = {};
  if (!attributs || typeof attributs !== 'object') return marques;
  for (const marque of MARQUES) if (attributs[marque] !== undefined && attributs[marque] !== null) marques[marque] = true;
  if (attributs.superscript !== undefined && attributs.superscript !== null) marques.superscript = true;
  else if (attributs.subscript !== undefined && attributs.subscript !== null) marques.subscript = true;
  const surlignage = attributs.highlight;
  if (surlignage && typeof surlignage === 'object' && couleurValide(surlignage.couleur)) marques.highlight = surlignage.couleur;
  const href = attributs.link && typeof attributs.link === 'object' ? attributs.link.href : undefined;
  if (typeof href === 'string' && lienAutorise(href)) marques.link = href;
  if (marques.code !== true && attributs.neutralisation !== undefined && attributs.neutralisation !== null && etat.exceptions < EXCEPTIONS_LUES_MAX) {
    etat.exceptions += 1;
    if (exceptionValideMemo(attributs.neutralisation)) {
      marques.neutralisation = { valeur: attributs.neutralisation.valeur, raison: attributs.neutralisation.raison };
    }
  }
  if (marques.code !== true && attributs.source !== undefined && attributs.source !== null) {
    const sources = refsDe(attributs.source);
    if (sources.length > 0) marques.sources = sources;
  }
  if (attributs.ia !== undefined && attributs.ia !== null) {
    const modele = typeof attributs.ia === 'object' ? attributs.ia.modele : undefined;
    marques.ia = typeof modele === 'string' ? modele.replace(INVISIBLES_RE, '').slice(0, MODELE_MAX) : '';
  }
  const suggestion = attributs.suggestion;
  if (suggestion && typeof suggestion === 'object' && (suggestion.t === 'ajout' || suggestion.t === 'retrait')) {
    marques.suggestion = suggestion.t;
    if (typeof suggestion.id === 'string' && ID_SUGGESTION_RE.test(suggestion.id)) marques.suggestionId = suggestion.id;
  }
  return marques;
}

function lireSpans(noeud: Y.XmlElement, etat: Etat, avecNotes = true): Span[] {
  const spans: Span[] = [];
  for (const enfant of noeud.toArray()) {
    if (etat.tronque) break;
    if (enfant instanceof Y.XmlText) {
      for (const op of enfant.toDelta() as { insert?: unknown; attributes?: Record<string, unknown> }[]) {
        if (typeof op.insert !== 'string') continue;
        const propre = prendre(etat, op.insert.replace(INVISIBLES_RE, ''));
        if (propre) spans.push({ text: propre, ...marquesDe(op.attributes, etat) });
        if (etat.tronque) break;
      }
    } else if (enfant instanceof Y.XmlElement && enfant.nodeName === 'hardBreak') {
      const saut = prendre(etat, '\n');
      if (saut) spans.push({ text: saut });
    } else if (enfant instanceof Y.XmlElement && enfant.nodeName === 'footnote') {
      if (!avecNotes) continue;
      const note = noteLue(attributsDe(enfant).texte);
      if (note === null) continue;
      if (prendre(etat, note) !== note) break;
      spans.push({ text: '', note });
    } else if (enfant instanceof Y.XmlElement && enfant.nodeName === 'mention') {
      const attributs = attributsDe(enfant);
      if (!mentionValide(attributs)) continue;
      const libelle = attributs.type === 'chemin' ? assainirLibelle(attributs.libelle, CHEMIN_OCTETS_MAX) : assainirLibelle(attributs.libelle);
      const pris = prendre(etat, libelle);
      if (pris !== libelle) break;
      const mention: NonNullable<Span['mention']> = { type: attributs.type, id: attributs.id };
      if (attributs.empreinte !== undefined) mention.empreinte = attributs.empreinte;
      spans.push({ text: libelle, mention });
    }
  }
  return spans;
}

function texteBrut(noeud: Y.XmlElement): string {
  let texte = '';
  for (const enfant of noeud.toArray()) {
    if (enfant instanceof Y.XmlText) {
      for (const op of enfant.toDelta() as { insert?: unknown }[]) {
        if (typeof op.insert === 'string') texte += op.insert;
      }
    }
  }
  return texte.replace(INVISIBLES_CODE_RE, '');
}

function lireEnfants(parent: Parent, profondeur: number, etat: Etat): Bloc[] {
  const blocs: Bloc[] = [];
  if (profondeur > PROFONDEUR_MAX) return blocs;
  // Passages are only valid at the fragment root; nested ones are ignored.
  const enfants = parent instanceof Y.XmlElement ? parent.toArray() : parent.toArray().flatMap((n) => (
    n instanceof Y.XmlElement && n.nodeName === PASSAGE_NODE ? n.toArray() : [n]
  ));
  for (const enfant of enfants) {
    if (etat.tronque) break;
    if (!(enfant instanceof Y.XmlElement)) continue;
    // Nested callouts and page breaks cannot be framed; the validator refuses them.
    if (parent instanceof Y.XmlElement && parent.nodeName === CALLOUT_NODE && (enfant.nodeName === CALLOUT_NODE || enfant.nodeName === 'pageBreak')) continue;
    const bloc = lireBloc(enfant, profondeur, etat);
    if (!bloc) continue;
    if (etat.blocs >= BLOCS_MAX && !etat.tronque) {
      etat.tronque = true;
      break;
    }
    etat.blocs += 1;
    blocs.push(bloc);
  }
  return blocs;
}

function lireBloc(noeud: Y.XmlElement, profondeur: number, etat: Etat): Bloc | null {
  switch (noeud.nodeName) {
    case 'paragraph': {
      const attributs = attributsDe(noeud);
      const bloc: Bloc = { type: 'paragraph', spans: lireSpans(noeud, etat) };
      const nature = NATURES.find((n) => n === attributs.nature);
      const confiance = CONFIANCES.find((c) => c === attributs.confiance);
      if (nature) bloc.nature = nature;
      if (confiance) bloc.confiance = confiance;
      if (alignementValide(attributs.alignement)) bloc.alignement = attributs.alignement;
      return bloc;
    }
    case 'heading': {
      const niveau = Number(attributsDe(noeud).level);
      const level = (niveau === 1 || niveau === 2 || niveau === 3 ? niveau : 1) as 1 | 2 | 3;
      const titre: Bloc = { type: 'heading', level, spans: lireSpans(noeud, etat, false) };
      const alignement = attributsDe(noeud).alignement;
      if (alignementValide(alignement)) titre.alignement = alignement;
      return titre;
    }
    case 'pageBreak':
      return profondeur === 1 ? { type: 'pageBreak' } : null;
    case REMOVED_PASSAGE_NODE:
      return profondeur === 1 ? { type: 'removedPassage' } : null;
    case 'image': {
      if (profondeur !== 1) return null;
      const a = attributsDe(noeud);
      const attributs = attributsImage(a.sha256, a.largeur, a.alignement, a.legende);
      return attributs ? { type: 'image', ...attributs } as Bloc : null;
    }
    case 'blocSource': {
      if (profondeur !== 1) return null;
      const a = attributsDe(noeud);
      return blocValide(a) ? { type: 'blocSource', bloc: copieBloc(a) } : null;
    }
    case 'blocAnalyse': {
      if (profondeur !== 1) return null;
      const a = attributsDe(noeud);
      return blocAnalyseValide(a) ? { type: 'blocAnalyse', analyse: copieBlocAnalyse(a) } : null;
    }
    case 'bulletList':
    case 'orderedList': {
      const items: Bloc[][] = [];
      for (const it of noeud.toArray()) {
        if (etat.tronque) break;
        if (it instanceof Y.XmlElement && it.nodeName === 'listItem') {
          if (!compter(etat)) break;
          items.push(lireEnfants(it, profondeur + 1, etat));
        }
      }
      return { type: noeud.nodeName, items };
    }
    case 'taskList': {
      const items: { checked: boolean; blocs: Bloc[] }[] = [];
      for (const it of noeud.toArray()) {
        if (etat.tronque) break;
        if (it instanceof Y.XmlElement && it.nodeName === 'taskItem') {
          if (!compter(etat)) break;
          const coche = attributsDe(it).checked;
          items.push({ checked: coche === true || coche === 'true', blocs: lireEnfants(it, profondeur + 1, etat) });
        }
      }
      return { type: 'taskList', items };
    }
    case 'blockquote':
      return { type: 'blockquote', blocs: lireEnfants(noeud, profondeur + 1, etat) };
    case CALLOUT_NODE: {
      if (profondeur !== 1) return null;
      const { title, tone } = attributsDe(noeud);
      return { type: 'callout', title: cleanLabel(title), tone: isCalloutTone(tone) ? tone : 'neutral', blocs: lireEnfants(noeud, profondeur, etat) };
    }
    case 'codeBlock':
      return { type: 'codeBlock', text: prendre(etat, texteBrut(noeud)) };
    case 'table': {
      const rows: LigneTableau[] = [];
      const largeurs: number[] = [];
      let lignesTronquees = false;
      for (const tr of noeud.toArray()) {
        if (etat.tronque) break;
        if (!(tr instanceof Y.XmlElement) || tr.nodeName !== 'tableRow') continue;
        if (rows.length >= LIGNES_MAX) {
          lignesTronquees = true;
          break;
        }
        if (!compter(etat)) break;
        const cells: Span[][] = [];
        const fonds: (number | null)[] = [];
        const portees: number[] = [];
        let header = false;
        let colonne = 0;
        for (const td of tr.toArray()) {
          if (etat.tronque || cells.length >= COLONNES_MAX) break;
          if (!(td instanceof Y.XmlElement) || (td.nodeName !== 'tableCell' && td.nodeName !== 'tableHeader')) continue;
          if (td.nodeName === 'tableHeader') header = true;
          const attributs = attributsDe(td);
          const portee = Number.isInteger(attributs.colspan) && (attributs.colspan as number) > 1 ? Math.min(attributs.colspan as number, COLONNES_MAX) : 1;
          fonds.push(couleurValide(attributs.fond) ? attributs.fond : null);
          portees.push(portee);
          if (Array.isArray(attributs.colwidth)) {
            attributs.colwidth.slice(0, portee).forEach((x: unknown, k: number) => {
              const col = colonne + k;
              if (col < COLONNES_MAX && Number.isInteger(x) && (x as number) > 0 && (x as number) <= 10000 && !largeurs[col]) largeurs[col] = x as number;
            });
          }
          colonne += portee;
          const spans: Span[] = [];
          for (const p of td.toArray()) {
            if (!(p instanceof Y.XmlElement) || p.nodeName !== 'paragraph') continue;
            if (spans.length > 0) {
              const saut = prendre(etat, '\n');
              if (saut) spans.push({ text: saut });
            }
            spans.push(...lireSpans(p, etat));
          }
          cells.push(spans);
        }
        const ligne: LigneTableau = { header, cells };
        if (fonds.some((f) => f !== null)) ligne.fonds = fonds;
        if (portees.some((x) => x > 1)) ligne.portees = portees;
        rows.push(ligne);
      }
      const table: Bloc = { type: 'table', rows };
      if (largeurs.some((x) => x > 0)) {
        const complet: number[] = [];
        for (let i = 0; i < largeurs.length; i += 1) complet.push(largeurs[i] || 0);
        table.largeurs = complet;
      }
      const legende = legendeValide(attributsDe(noeud).legende);
      if (legende) table.legende = legende;
      if (lignesTronquees) table.tronque = true;
      return table;
    }
    default:
      return null;
  }
}

export function lireBlocs(fragment: Y.XmlFragment): Bloc[] {
  const etat: Etat = { blocs: 0, caracteres: 0, tronque: false, exceptions: 0 };
  const blocs = lireEnfants(fragment, 1, etat);
  if (etat.tronque) blocs.push({ type: 'tronque' });
  return blocs;
}

function texteSpans(spans: Span[]): string {
  return spans.map((s) => (s.note !== undefined ? ` [note : ${s.note}]` : s.link ? `[${s.text}](${s.link})` : s.text)).join('');
}

function prefixer(texte: string, premier: string, suite: string): string {
  return texte
    .split('\n')
    .map((l, i) => (i === 0 ? premier : suite) + l)
    .join('\n');
}

const LIBELLE_NATURE: Record<Nature, string> = { constat: 'Constat', interpretation: 'Interprétation', hypothese: 'Hypothèse' };
const LIBELLE_CONFIANCE: Record<Confiance, string> = { faible: 'faible', moyenne: 'moyenne', elevee: 'élevée' };

export function reperePourTexte(nature: Nature | undefined, confiance: Confiance | undefined): string {
  if (!nature) return '';
  const avecConfiance = confiance && nature !== 'constat' ? `, confiance ${LIBELLE_CONFIANCE[confiance]}` : '';
  return `[${LIBELLE_NATURE[nature]}${avecConfiance}] `;
}

function texteBloc(b: Bloc): string {
  switch (b.type) {
    case 'paragraph':
      return reperePourTexte(b.nature, b.confiance) + texteSpans(b.spans);
    case 'heading':
      return '#'.repeat(b.level) + ' ' + texteSpans(b.spans);
    case 'bulletList':
      return b.items.map((it) => prefixer(blocsVersTexte(it), '- ', '  ')).join('\n');
    case 'orderedList':
      return b.items.map((it, i) => prefixer(blocsVersTexte(it), `${i + 1}. `, '   ')).join('\n');
    case 'taskList':
      return b.items.map((it) => prefixer(blocsVersTexte(it.blocs), it.checked ? '- [x] ' : '- [ ] ', '  ')).join('\n');
    case 'blockquote':
      return prefixer(blocsVersTexte(b.blocs), '> ', '> ');
    case 'callout':
      return [b.title, blocsVersTexte(b.blocs)].filter(Boolean).join('\n');
    case 'codeBlock':
      return '```\n' + b.text + '\n```';
    case 'table':
      return (b.legende ? [b.legende] : [])
        .concat(b.rows.map((r) => '| ' + r.cells.map((c) => texteSpans(c).replace(/\n/g, ' ')).join(' | ') + ' |'))
        .concat(b.tronque ? ['[texte tronqué]'] : [])
        .join('\n');
    case 'image':
      return b.legende ?? '';
    case 'tronque':
      return '[texte tronqué]';
    default:
      return '';
  }
}

export function blocsVersTexte(blocs: Bloc[]): string {
  return blocs.filter((b) => b.type !== 'pageBreak' && b.type !== 'removedPassage' && !(b.type === 'image' && !b.legende)).map(texteBloc).join('\n\n');
}

const BLOCS_SANS_TEXTE = new Set(['image', 'blocSource', 'blocAnalyse']);

export function estBlocSansTexte(type: unknown): boolean {
  return typeof type === 'string' && BLOCS_SANS_TEXTE.has(type);
}

export function aDuContenu(blocs: Bloc[] | null | undefined): boolean {
  if (!Array.isArray(blocs)) return false;
  return hasTextlessBlock(blocs) || blocsVersTexte(blocs).trim() !== '';
}

const hasTextlessBlock = (blocs: Bloc[]): boolean =>
  blocs.some((b) => estBlocSansTexte(b.type) || (b.type === 'callout' && hasTextlessBlock(b.blocs)));

export function narratifRedige(
  etat: { texte?: Record<string, unknown>; blocs?: Record<string, Bloc[]> } | null | undefined,
  cles: readonly string[],
): Record<string, string> | null {
  const narratif: Record<string, string> = {};
  for (const cle of cles) {
    const brut = etat?.texte?.[cle];
    const texte = typeof brut === 'string' ? brut : '';
    if (texte.trim() || hasTextlessBlock(etat?.blocs?.[cle] ?? [])) narratif[cle] = texte;
  }
  return Object.keys(narratif).length ? narratif : null;
}

function spansContiennentIa(spans: Span[]): boolean {
  return spans.some((s) => s.ia !== undefined);
}

export function contientIa(blocs: Bloc[]): boolean {
  return blocs.some((b) => {
    switch (b.type) {
      case 'paragraph':
      case 'heading':
        return spansContiennentIa(b.spans);
      case 'bulletList':
      case 'orderedList':
        return b.items.some(contientIa);
      case 'taskList':
        return b.items.some((it) => contientIa(it.blocs));
      case 'blockquote':
      case 'callout':
        return contientIa(b.blocs);
      case 'table':
        return b.rows.some((r) => r.cells.some(spansContiennentIa));
      default:
        return false;
    }
  });
}
