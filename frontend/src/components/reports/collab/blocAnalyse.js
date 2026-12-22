import { Node } from '@tiptap/core';
import { NodeSelection } from '@tiptap/pm/state';
import { blockInsertionPoint } from './restrictedPassage.js';

export const TYPES_ANALYSE = ['matrice_risque', 'attack', 'chronologie', 'graphique'];
export const CLES_ANALYSE = ['type', 'instantane', 'empreinte', 'releveLe'];
export const SLASH_ANALYSE = { matrice_risque: '/risques', attack: '/attack', chronologie: '/chronologie', graphique: '/graphique' };

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const ISO_SECONDES = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;

const objetSimple = (v) => {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
};

export const estTypeAnalyse = (v) => typeof v === 'string' && TYPES_ANALYSE.includes(v);

function dateSecondesValide(v) {
  if (typeof v !== 'string' || !ISO_SECONDES.test(v)) return false;
  const t = Date.parse(v);
  return Number.isFinite(t) && new Date(t).toISOString() === v.replace('Z', '.000Z');
}

export function blocAnalyseValide(attrs) {
  if (!objetSimple(attrs)) return false;
  const cles = Object.keys(attrs);
  if (cles.length !== CLES_ANALYSE.length || !CLES_ANALYSE.every((c) => cles.includes(c))) return false;
  return estTypeAnalyse(attrs.type)
    && typeof attrs.instantane === 'string' && UUID.test(attrs.instantane)
    && typeof attrs.empreinte === 'string' && HEX64.test(attrs.empreinte)
    && dateSecondesValide(attrs.releveLe);
}

export function copieBlocAnalyse(b) {
  return { type: b.type, instantane: b.instantane, empreinte: b.empreinte, releveLe: b.releveLe };
}

export function resumeAnalyse(attrs) {
  if (!attrs || !estTypeAnalyse(attrs.type)) return '';
  return attrs.type;
}

function lireJson(texte) {
  try {
    return JSON.parse(texte);
  } catch {
    return null;
  }
}

export const BlocAnalyse = Node.create({
  name: 'blocAnalyse',
  atom: true,
  selectable: true,
  draggable: false,

  addOptions() {
    return { caseId: null, vue: null, modifiable: null };
  },

  addAttributes() {
    const attribut = () => ({ default: null, renderHTML: () => ({}), parseHTML: () => null });
    return { type: attribut(), instantane: attribut(), empreinte: attribut(), releveLe: attribut() };
  },

  parseHTML() {
    const dossier = this.options.caseId ? String(this.options.caseId) : null;
    return [
      {
        tag: 'div[data-bloc-analyse]',
        getAttrs: (element) => {
          if (!dossier || element.getAttribute('data-dossier') !== dossier) return false;
          const brut = lireJson(element.getAttribute('data-bloc') || '');
          return blocAnalyseValide(brut) ? copieBlocAnalyse(brut) : false;
        },
      },
    ];
  },

  renderHTML({ node }) {
    const sortie = { class: 'fl-bloc-analyse', 'data-bloc-analyse': '', 'data-type': String(node.attrs.type || '') };
    if (this.options.caseId) sortie['data-dossier'] = String(this.options.caseId);
    if (blocAnalyseValide(node.attrs)) sortie['data-bloc'] = JSON.stringify(copieBlocAnalyse(node.attrs));
    return ['div', sortie];
  },

  renderText({ node }) {
    return resumeAnalyse(node.attrs);
  },

  addNodeView() {
    return this.options.vue || null;
  },

  addCommands() {
    return {
      insererBlocAnalyse: (brut) => ({ state, tr, dispatch }) => {
        if (!blocAnalyseValide(brut)) return false;
        const { $to } = state.selection;
        const { pos, end } = blockInsertionPoint($to);
        const bloc = state.schema.nodes.blocAnalyse.create(copieBlocAnalyse(brut));
        const paragraphe = state.schema.nodes.paragraph;
        const enFin = pos >= end;
        const noeuds = enFin && paragraphe ? [bloc, paragraphe.createAndFill()] : [bloc];
        if (dispatch) {
          tr.insert(pos, noeuds);
          tr.setSelection(NodeSelection.create(tr.doc, pos));
          dispatch(tr.scrollIntoView());
        }
        return true;
      },
    };
  },
});

export default BlocAnalyse;
