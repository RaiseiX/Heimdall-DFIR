import { Extension } from '@tiptap/core';

export const ALIGNEMENTS = ['centre', 'droite', 'justifie'];

const TYPES = ['paragraph', 'heading'];

export const alignementValide = (valeur) => ALIGNEMENTS.includes(valeur);

function blocsDe(state) {
  const { from, to } = state.selection;
  const trouves = [];
  state.doc.nodesBetween(from, to, (noeud, pos) => {
    if (TYPES.includes(noeud.type.name)) {
      trouves.push({ noeud, pos });
      return false;
    }
    return true;
  });
  return trouves;
}

export function alignementDeSelection(state) {
  const premier = blocsDe(state)[0];
  if (!premier) return null;
  return alignementValide(premier.noeud.attrs.alignement) ? premier.noeud.attrs.alignement : null;
}

export const AlignementTexte = Extension.create({
  name: 'alignementTexte',

  addGlobalAttributes() {
    return [
      {
        types: TYPES,
        attributes: {
          alignement: {
            default: null,
            parseHTML: (element) => {
              const valeur = element.getAttribute('data-alignement');
              return alignementValide(valeur) ? valeur : null;
            },
            renderHTML: (attributs) => (alignementValide(attributs.alignement) ? { 'data-alignement': attributs.alignement } : {}),
          },
        },
      },
    ];
  },

  addCommands() {
    return {
      definirAlignement: (valeur) => ({ state, tr, dispatch }) => {
        if (valeur !== null && !alignementValide(valeur)) return false;
        const blocs = blocsDe(state);
        if (blocs.length === 0) return false;
        blocs.forEach(({ noeud, pos }) => {
          if (noeud.attrs.alignement === valeur) return;
          tr.setNodeMarkup(pos, undefined, { ...noeud.attrs, alignement: valeur });
        });
        if (dispatch) dispatch(tr);
        return true;
      },
    };
  },
});

export default AlignementTexte;
