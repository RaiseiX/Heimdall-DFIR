import { Node } from '@tiptap/core';
import { NodeSelection } from '@tiptap/pm/state';
import { blockInsertionPoint } from './restrictedPassage.js';

export const TYPES_BLOC = ['ioc', 'preuve', 'evenement', 'technique', 'carnet'];
export const TYPES_INSERABLES = ['ioc', 'evenement', 'preuve', 'technique', 'carnet'];
export const CLES_BLOC = ['type', 'ref', 'fige', 'empreinte', 'figeLe'];

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ID_EVENEMENT = /^[1-9]\d{0,18}$/;
const HEX16 = /^[0-9a-f]{16}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const ISO_SECONDES = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const ISO_MS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

const CLES_FIGE = {
  ioc: ['valeur', 'type', 'malveillant'],
  preuve: ['nom', 'sha256', 'verseeLe', 'piece'],
  evenement: ['horodatage', 'hote', 'utilisateur', 'description', 'chemin', 'source'],
  technique: ['techniqueId', 'nom', 'tactique'],
  carnet: ['titre', 'texte', 'auteur', 'date'],
};

const objetSimple = (v) => {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
};

export const estTypeBloc = (v) => typeof v === 'string' && TYPES_BLOC.includes(v);

function refValide(type, ref) {
  if (type === 'carnet') return ref === null;
  if (type !== 'evenement') return typeof ref === 'string' && UUID.test(ref);
  if (!objetSimple(ref) || typeof ref.id !== 'string' || !ID_EVENEMENT.test(ref.id)) return false;
  return Object.keys(ref).every((cle) => cle === 'id' || (cle === 'd' && typeof ref.d === 'string' && HEX16.test(ref.d)));
}

function figeValide(type, fige) {
  if (!objetSimple(fige)) return false;
  const attendues = CLES_FIGE[type];
  const cles = Object.keys(fige);
  if (cles.length !== attendues.length || !attendues.every((c) => Object.prototype.hasOwnProperty.call(fige, c))) return false;
  if (type === 'preuve') {
    if (typeof fige.sha256 !== 'string' || !HEX64.test(fige.sha256)) return false;
    if (typeof fige.verseeLe !== 'string' || !ISO_MS.test(fige.verseeLe)) return false;
  }
  return cles.every((c) => {
    const v = fige[c];
    return v === null || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean';
  });
}

export function blocValide(attrs) {
  if (!objetSimple(attrs)) return false;
  const cles = Object.keys(attrs);
  if (cles.length !== CLES_BLOC.length || !CLES_BLOC.every((c) => cles.includes(c))) return false;
  if (!estTypeBloc(attrs.type) || !refValide(attrs.type, attrs.ref) || !figeValide(attrs.type, attrs.fige)) return false;
  return typeof attrs.empreinte === 'string' && HEX64.test(attrs.empreinte) && typeof attrs.figeLe === 'string' && ISO_SECONDES.test(attrs.figeLe);
}

export function copieBloc(b) {
  const ref = b.ref !== null && typeof b.ref === 'object' ? { ...b.ref } : b.ref;
  return { type: b.type, ref, fige: { ...b.fige }, empreinte: b.empreinte, figeLe: b.figeLe };
}

export function dateUtcBloc(iso, avecSecondes = false) {
  if (typeof iso !== 'string' || iso.length < 16) return '';
  const fin = avecSecondes ? 19 : 16;
  return `${iso.slice(0, 10)} ${iso.slice(11, fin)} UTC`;
}

export function champsModifies(avant, apres) {
  if (!objetSimple(avant) || !objetSimple(apres)) return [];
  const cles = new Set([...Object.keys(avant), ...Object.keys(apres)]);
  return [...cles].filter((c) => avant[c] !== apres[c]);
}

export function resumeBloc(attrs) {
  if (!attrs || !objetSimple(attrs.fige)) return '';
  const f = attrs.fige;
  if (attrs.type === 'ioc') return String(f.valeur ?? '');
  if (attrs.type === 'preuve') return String(f.nom ?? '');
  if (attrs.type === 'evenement') return String(f.description ?? '');
  if (attrs.type === 'technique') return `${f.techniqueId ?? ''} ${f.nom ?? ''}`.trim();
  if (attrs.type === 'carnet') return String(f.titre ?? '');
  return '';
}

function lireJson(texte) {
  try {
    return JSON.parse(texte);
  } catch {
    return null;
  }
}

export const BlocSource = Node.create({
  name: 'blocSource',
  atom: true,
  selectable: true,
  draggable: false,

  addOptions() {
    return { caseId: null, vue: null, modifiable: null };
  },

  addAttributes() {
    const attribut = () => ({ default: null, renderHTML: () => ({}), parseHTML: () => null });
    return { type: attribut(), ref: attribut(), fige: attribut(), empreinte: attribut(), figeLe: attribut() };
  },

  parseHTML() {
    const dossier = this.options.caseId ? String(this.options.caseId) : null;
    return [
      {
        tag: 'div[data-bloc-source]',
        getAttrs: (element) => {
          if (!dossier || element.getAttribute('data-dossier') !== dossier) return false;
          const brut = lireJson(element.getAttribute('data-bloc') || '');
          return blocValide(brut) ? copieBloc(brut) : false;
        },
      },
    ];
  },

  renderHTML({ node }) {
    const sortie = { class: 'fl-bloc-source', 'data-bloc-source': '', 'data-type': String(node.attrs.type || '') };
    if (this.options.caseId) sortie['data-dossier'] = String(this.options.caseId);
    if (blocValide(node.attrs)) sortie['data-bloc'] = JSON.stringify(copieBloc(node.attrs));
    return ['div', sortie];
  },

  renderText({ node }) {
    return resumeBloc(node.attrs);
  },

  addNodeView() {
    return this.options.vue || null;
  },

  addCommands() {
    return {
      insererBlocSource: (brut) => ({ state, tr, dispatch }) => {
        if (!blocValide(brut)) return false;
        const { $to } = state.selection;
        const { pos, end } = blockInsertionPoint($to);
        const bloc = state.schema.nodes.blocSource.create(copieBloc(brut));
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

export default BlocSource;
