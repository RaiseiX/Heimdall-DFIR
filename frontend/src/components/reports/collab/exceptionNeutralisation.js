import { Mark } from '@tiptap/core';
import { INVISIBLES_RE, trouverIndicateurs } from '../../../lib/neutralisation';

export const NOM_EXCEPTION = 'neutralisation';
export const RAISON_MIN = 3;
export const RAISON_MAX = 300;
export const VALEUR_MAX = 2048;

const CONTROLE_RE = /[\u0000-\u001F\u007F-\u009F]/;

export function raisonValide(raison) {
  if (typeof raison !== 'string') return false;
  const nette = raison.trim();
  if (nette.length < RAISON_MIN || nette.length > RAISON_MAX) return false;
  return !CONTROLE_RE.test(nette) && !INVISIBLES_RE.test(nette);
}

export function valeurValide(valeur) {
  if (typeof valeur !== 'string' || valeur.length < 1 || valeur.length > VALEUR_MAX) return false;
  if (INVISIBLES_RE.test(valeur)) return false;
  const trouves = trouverIndicateurs(valeur);
  return trouves.length === 1 && trouves[0].debut === 0 && trouves[0].fin === valeur.length;
}

export function exceptionValide(exception) {
  if (!exception || typeof exception !== 'object' || Array.isArray(exception)) return false;
  const cles = Object.keys(exception);
  if (cles.length !== 2 || !cles.includes('valeur') || !cles.includes('raison')) return false;
  return valeurValide(exception.valeur) && raisonValide(exception.raison);
}

export const ExceptionNeutralisation = Mark.create({
  name: NOM_EXCEPTION,
  inclusive: false,
  excludes: NOM_EXCEPTION,

  addAttributes() {
    const attribut = () => ({ default: null, renderHTML: () => ({}), parseHTML: () => null });
    return { valeur: attribut(), raison: attribut() };
  },

  parseHTML() {
    return [];
  },

  renderHTML() {
    return ['span', { class: 'fl-exception' }, 0];
  },
});

function marqueDe(noeud, type) {
  return noeud.marks.find((m) => m.type === type) || null;
}

export function exceptionSur(state, from, to) {
  const type = state.schema.marks[NOM_EXCEPTION];
  if (!type || !(from < to)) return null;
  let attrs = null;
  let complet = true;
  let vu = false;
  state.doc.nodesBetween(from, to, (noeud) => {
    if (!noeud.isText) return true;
    vu = true;
    const marque = marqueDe(noeud, type);
    if (!marque) {
      complet = false;
    } else if (!attrs) {
      attrs = { valeur: marque.attrs.valeur, raison: marque.attrs.raison };
    } else if (attrs.valeur !== marque.attrs.valeur || attrs.raison !== marque.attrs.raison) {
      complet = false;
    }
    return false;
  });
  return vu && complet && attrs ? attrs : null;
}

function posable(state, from, to) {
  const code = state.schema.marks.code;
  let ok = true;
  state.doc.nodesBetween(from, to, (noeud) => {
    if (noeud.type.name === 'codeBlock') ok = false;
    if (noeud.isText && code && noeud.marks.some((m) => m.type === code)) ok = false;
    return ok;
  });
  return ok;
}

export function poserException(editor, from, to, valeur, raison) {
  if (!editor || editor.isDestroyed || !editor.isEditable) return false;
  const { state, view } = editor;
  const type = state.schema.marks[NOM_EXCEPTION];
  if (!type || !(from < to) || to > state.doc.content.size) return false;
  const nette = typeof raison === 'string' ? raison.trim() : raison;
  if (!exceptionValide({ valeur, raison: nette })) return false;
  if (state.doc.textBetween(from, to, '\n', '\n') !== valeur) return false;
  if (!posable(state, from, to)) return false;
  view.dispatch(state.tr.removeMark(from, to, type).addMark(from, to, type.create({ valeur, raison: nette })));
  return true;
}

export function retirerException(editor, from, to) {
  if (!editor || editor.isDestroyed || !editor.isEditable) return false;
  const { state, view } = editor;
  const type = state.schema.marks[NOM_EXCEPTION];
  if (!type || !(from < to) || to > state.doc.content.size) return false;
  const attrs = exceptionSur(state, from, to);
  if (!attrs || state.doc.textBetween(from, to, '\n', '\n') !== attrs.valeur) return false;
  view.dispatch(state.tr.removeMark(from, to, type));
  return true;
}
