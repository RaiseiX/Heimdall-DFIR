import { Mark, mergeAttributes, isMarkActive } from '@tiptap/core';

export const COULEURS_PALETTE = 12;

export const couleurValide = (valeur) => Number.isInteger(valeur) && valeur >= 0 && valeur < COULEURS_PALETTE;

const basculer = (nom, autre) => ({ state, tr, dispatch }) => {
  const type = state.schema.marks[nom];
  const oppose = state.schema.marks[autre];
  if (!type || !oppose) return false;
  const { selection } = tr;
  const actif = isMarkActive(state, type);
  if (!dispatch) return true;
  if (selection.empty) {
    if (actif) tr.removeStoredMark(type);
    else tr.removeStoredMark(oppose).addStoredMark(type.create());
    return true;
  }
  selection.ranges.forEach(({ $from, $to }) => {
    if (actif) {
      tr.removeMark($from.pos, $to.pos, type);
    } else {
      tr.removeMark($from.pos, $to.pos, oppose);
      tr.addMark($from.pos, $to.pos, type.create());
    }
  });
  return true;
};

export const Exposant = Mark.create({
  name: 'superscript',
  excludes: 'superscript subscript',
  parseHTML() {
    return [{ tag: 'sup' }];
  },
  renderHTML({ HTMLAttributes }) {
    return ['sup', mergeAttributes(HTMLAttributes), 0];
  },
  addCommands() {
    return {
      toggleSuperscript: () => basculer('superscript', 'subscript'),
    };
  },
});

export const Indice = Mark.create({
  name: 'subscript',
  excludes: 'superscript subscript',
  parseHTML() {
    return [{ tag: 'sub' }];
  },
  renderHTML({ HTMLAttributes }) {
    return ['sub', mergeAttributes(HTMLAttributes), 0];
  },
  addCommands() {
    return {
      toggleSubscript: () => basculer('subscript', 'superscript'),
    };
  },
});

export const Surlignage = Mark.create({
  name: 'highlight',
  addAttributes() {
    return {
      couleur: {
        default: 0,
        parseHTML: (element) => Number(element.getAttribute('data-couleur')),
        renderHTML: () => ({}),
      },
    };
  },
  parseHTML() {
    return [
      {
        tag: 'mark[data-couleur]',
        getAttrs: (element) => {
          const texte = element.getAttribute('data-couleur');
          return /^\d{1,2}$/.test(texte) && couleurValide(Number(texte)) ? { couleur: Number(texte) } : false;
        },
      },
    ];
  },
  renderHTML({ mark, HTMLAttributes }) {
    return ['mark', mergeAttributes(HTMLAttributes, { class: 'fl-surligne', 'data-couleur': String(mark.attrs.couleur) }), 0];
  },
  addCommands() {
    return {
      definirSurlignage: (couleur) => ({ commands }) => {
        if (!couleurValide(couleur)) return false;
        return commands.setMark(this.name, { couleur });
      },
      retirerSurlignage: () => ({ commands }) => commands.unsetMark(this.name),
    };
  },
});
