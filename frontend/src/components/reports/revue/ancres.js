import * as Y from 'yjs';
import { ySyncPluginKey, absolutePositionToRelativePosition, relativePositionToAbsolutePosition } from '@tiptap/y-tiptap';

export const EXTRAIT_MAX = 300;

function versBase64(octets) {
  let binaire = '';
  octets.forEach((o) => { binaire += String.fromCharCode(o); });
  return btoa(binaire);
}

function depuisBase64(texte) {
  const binaire = atob(texte);
  const octets = new Uint8Array(binaire.length);
  for (let i = 0; i < binaire.length; i += 1) octets[i] = binaire.charCodeAt(i);
  return octets;
}

function etatSync(editeur) {
  if (!editeur || editeur.isDestroyed) return null;
  const etat = ySyncPluginKey.getState(editeur.state);
  if (!etat || !etat.type || !etat.binding || !etat.binding.mapping || !etat.doc) return null;
  return etat;
}

export function sectionDe(editeur) {
  if (!editeur || editeur.isDestroyed || !editeur.view || !editeur.view.dom) return null;
  const cle = editeur.view.dom.getAttribute('data-section');
  return cle || null;
}

export function ancresDeSelection(editeur) {
  const etat = etatSync(editeur);
  const section = sectionDe(editeur);
  if (!etat || !section) return null;
  const { from, to } = editeur.state.selection;
  if (from === to) return null;
  const extrait = editeur.state.doc.textBetween(from, to, ' ').replace(/\s+/g, ' ').trim();
  if (extrait === '') return null;
  try {
    const debut = absolutePositionToRelativePosition(from, etat.type, etat.binding.mapping);
    const fin = absolutePositionToRelativePosition(to, etat.type, etat.binding.mapping);
    return {
      section,
      ancre_debut: versBase64(Y.encodeRelativePosition(debut)),
      ancre_fin: versBase64(Y.encodeRelativePosition(fin)),
      extrait: Array.from(extrait).slice(0, EXTRAIT_MAX).join(''),
    };
  } catch {
    return null;
  }
}

export function plageDeAncres(editeur, ancreDebut, ancreFin) {
  const etat = etatSync(editeur);
  if (!etat || typeof ancreDebut !== 'string' || typeof ancreFin !== 'string') return null;
  try {
    const de = relativePositionToAbsolutePosition(etat.doc, etat.type, Y.decodeRelativePosition(depuisBase64(ancreDebut)), etat.binding.mapping);
    const a = relativePositionToAbsolutePosition(etat.doc, etat.type, Y.decodeRelativePosition(depuisBase64(ancreFin)), etat.binding.mapping);
    if (de === null || a === null || de >= a) return null;
    const taille = editeur.state.doc.content.size;
    if (a > taille) return null;
    return { de, a };
  } catch {
    return null;
  }
}

const RELOCATION_MIN = 12;

export function rangeOfExcerpt(editor, excerpt) {
  if (!editor || editor.isDestroyed || typeof excerpt !== 'string' || Array.from(excerpt).length < RELOCATION_MIN) return null;
  let text = '';
  const positions = [];
  const push = (char, pos) => {
    if (/\s/.test(char)) {
      if (text === '' || text.endsWith(' ')) return;
      text += ' ';
    } else {
      text += char;
    }
    positions.push(pos);
  };
  editor.state.doc.descendants((node, pos) => {
    if (node.isText) for (let i = 0; i < node.text.length; i += 1) push(node.text[i], pos + i);
    else push(' ', pos);
  });
  const first = text.indexOf(excerpt);
  if (first === -1 || text.indexOf(excerpt, first + 1) !== -1) return null;
  return { de: positions[first], a: positions[first + excerpt.length - 1] + 1 };
}
