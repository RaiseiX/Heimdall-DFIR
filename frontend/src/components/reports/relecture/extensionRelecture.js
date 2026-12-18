import { Extension } from '@tiptap/core';
import { Plugin, PluginKey } from '@tiptap/pm/state';
import { Decoration, DecorationSet } from '@tiptap/pm/view';

export const cleRelecture = new PluginKey('relecture');

const CLASSE = 'fl-relecture-passage';
const CLASSE_CHOISI = 'fl-relecture-passage fl-relecture-choisi';

function construire(doc, { remarques, choisie }) {
  const taille = doc.content.size;
  const decorations = remarques
    .filter((r) => r.de >= 0 && r.a <= taille && r.de < r.a)
    .map((r) => Decoration.inline(r.de, r.a, {
      class: r.empreinte === choisie ? CLASSE_CHOISI : CLASSE,
      'data-relecture': r.regle,
    }));
  return DecorationSet.create(doc, decorations);
}

export const ExtensionRelecture = Extension.create({
  name: 'relecture',
  addProseMirrorPlugins() {
    return [new Plugin({
      key: cleRelecture,
      state: {
        init: () => DecorationSet.empty,
        apply(tr, ensemble) {
          const meta = tr.getMeta(cleRelecture);
          if (meta) return construire(tr.doc, meta);
          return tr.docChanged ? ensemble.map(tr.mapping, tr.doc) : ensemble;
        },
      },
      props: {
        decorations(state) {
          return cleRelecture.getState(state);
        },
      },
    })];
  },
});

export function poserRelecture(editor, remarques, choisie = null) {
  if (!editor || editor.isDestroyed) return;
  const tr = editor.state.tr.setMeta(cleRelecture, { remarques, choisie }).setMeta('addToHistory', false);
  editor.view.dispatch(tr);
}
