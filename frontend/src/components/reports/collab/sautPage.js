import { Node } from '@tiptap/core';
import { TextSelection } from '@tiptap/pm/state';
import { blockInsertionPoint } from './restrictedPassage.js';

export const SautPage = Node.create({
  name: 'pageBreak',
  atom: true,
  selectable: true,
  draggable: false,

  addOptions() {
    return { libelle: '' };
  },

  parseHTML() {
    return [{ tag: 'div[data-saut-page]' }];
  },

  renderHTML() {
    return ['div', {
      class: 'fl-saut-page',
      'data-saut-page': '',
      'data-libelle': this.options.libelle || '',
      contenteditable: 'false',
    }];
  },

  addCommands() {
    return {
      insererSautPage: () => ({ state, tr, dispatch }) => {
        const { $to } = state.selection;
        const { pos, end } = blockInsertionPoint($to);
        const saut = state.schema.nodes.pageBreak.create();
        const paragraphe = state.schema.nodes.paragraph;
        const enFin = pos >= end;
        const noeuds = enFin && paragraphe ? [saut, paragraphe.createAndFill()] : [saut];
        if (dispatch) {
          tr.insert(pos, noeuds);
          tr.setSelection(TextSelection.near(tr.doc.resolve(Math.min(pos + saut.nodeSize, tr.doc.content.size))));
          dispatch(tr.scrollIntoView());
        }
        return true;
      },
    };
  },
});

export default SautPage;
