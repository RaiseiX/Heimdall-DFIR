import { Mark } from '@tiptap/core';

export const NOM_SUGGESTION = 'suggestion';
export const TYPES_SUGGESTION = ['ajout', 'retrait'];

const HEX16 = /^[0-9a-f]{16}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export function suggestionValide(valeur) {
  if (valeur === null || typeof valeur !== 'object' || Array.isArray(valeur)) return false;
  const cles = Object.keys(valeur);
  if (cles.length !== 3 || !cles.includes('t') || !cles.includes('id') || !cles.includes('auteur')) return false;
  return TYPES_SUGGESTION.includes(valeur.t)
    && typeof valeur.id === 'string' && HEX16.test(valeur.id)
    && typeof valeur.auteur === 'string' && UUID.test(valeur.auteur);
}

export function genererIdSuggestion() {
  const octets = new Uint8Array(8);
  globalThis.crypto.getRandomValues(octets);
  return Array.from(octets, (o) => o.toString(16).padStart(2, '0')).join('');
}

export function marqueSuggestionDe(noeud) {
  if (!noeud || !noeud.isText) return null;
  const marque = noeud.marks.find((m) => m.type.name === NOM_SUGGESTION);
  if (!marque) return null;
  const valeur = { t: marque.attrs.t, id: marque.attrs.id, auteur: marque.attrs.auteur };
  return suggestionValide(valeur) ? valeur : null;
}

export const SuggestionRapport = Mark.create({
  name: NOM_SUGGESTION,
  inclusive: false,

  addAttributes() {
    return {
      t: { default: null, renderHTML: () => ({}), parseHTML: () => null },
      id: { default: null, renderHTML: () => ({}), parseHTML: () => null },
      auteur: { default: null, renderHTML: () => ({}), parseHTML: () => null },
    };
  },

  parseHTML() {
    return [];
  },

  renderHTML({ mark }) {
    const { t, id, auteur } = mark.attrs;
    return [
      'span',
      {
        class: t === 'retrait' ? 'fl-suggestion fl-suggestion-retrait' : 'fl-suggestion fl-suggestion-ajout',
        'data-suggestion': t || '',
        'data-suggestion-id': id || '',
        'data-suggestion-auteur': auteur || '',
      },
      0,
    ];
  },
});

export default SuggestionRapport;
