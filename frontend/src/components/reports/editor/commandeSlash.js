import { Extension } from '@tiptap/core';
import { Plugin, PluginKey } from '@tiptap/pm/state';

const MOTIF = /^\/([^\s/]*)$/;

export const cleSlash = new PluginKey('commandeSlash');

function lire(state) {
  const { selection } = state;
  if (!selection.empty) return null;
  const { $from } = selection;
  const parent = $from.parent;
  if (parent.type.name !== 'paragraph') return null;
  const m = MOTIF.exec(parent.textContent);
  if (!m || $from.parentOffset !== parent.content.size) return null;
  return { from: $from.start(), to: $from.end(), requete: m[1] };
}

export const CommandeSlash = Extension.create({
  name: 'commandeSlash',

  addOptions() {
    return {
      obtenir: () => [],
      onEtat: () => {},
      executer: () => {},
    };
  },

  addProseMirrorPlugins() {
    const options = this.options;
    const editor = this.editor;
    let index = 0;
    let ferme = null;
    let courant = null;
    let cleCourante = null;

    const publier = (view) => {
      let rect = null;
      if (courant) {
        try {
          const c = view.coordsAtPos(courant.to);
          rect = { top: c.top, bottom: c.bottom, left: c.left, width: 0 };
        } catch {
          rect = { top: 0, bottom: 0, left: 0, width: 0 };
        }
      }
      options.onEtat(courant ? { ...courant, index, rect } : null);
    };

    const recalculer = (view) => {
      const lu = view.editable ? lire(view.state) : null;
      const cle = lu ? `${lu.from}:${lu.requete}` : null;
      if (!lu || (ferme !== null && ferme !== lu.from)) ferme = null;
      const visible = lu && ferme !== lu.from ? lu : null;
      if (cle !== cleCourante) index = 0;
      cleCourante = cle;
      courant = visible;
      publier(view);
    };

    return [
      new Plugin({
        key: cleSlash,
        view: () => ({
          update: (view) => recalculer(view),
          destroy: () => options.onEtat(null),
        }),
        props: {
          handleKeyDown: (view, event) => {
            if (!courant) return false;
            const items = options.obtenir(courant.requete);
            if (event.key === 'Escape') {
              ferme = courant.from;
              courant = null;
              publier(view);
              return true;
            }
            if (!items.length) return false;
            if (event.key === 'ArrowDown') {
              index = (index + 1) % items.length;
              publier(view);
              return true;
            }
            if (event.key === 'ArrowUp') {
              index = (index - 1 + items.length) % items.length;
              publier(view);
              return true;
            }
            if (event.key === 'Enter') {
              const choix = items[index];
              const plage = { from: courant.from, to: courant.to };
              courant = null;
              publier(view);
              options.executer(choix, plage, editor);
              return true;
            }
            return false;
          },
        },
      }),
    ];
  },
});

export default CommandeSlash;
