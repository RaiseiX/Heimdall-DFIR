import { Extension } from '@tiptap/core';
import { Plugin, PluginKey } from '@tiptap/pm/state';
import { mentionValide } from '../collab/mentionRapport';

const MOTIF = /(^|\s)@([^\s@]{0,128})$/;
const BLOCS = new Set(['paragraph', 'heading']);
const FEUILLE = '￼';

export const cleMention = new PluginKey('commandeMention');

function lire(state) {
  const { selection } = state;
  if (!selection.empty) return null;
  const { $from } = selection;
  const parent = $from.parent;
  if (!BLOCS.has(parent.type.name)) return null;
  const avant = parent.textBetween(0, $from.parentOffset, undefined, FEUILLE);
  const m = MOTIF.exec(avant);
  if (!m) return null;
  const decalage = m.index + m[1].length;
  return { from: $from.start() + decalage, to: $from.pos, requete: m[2] };
}

export function insererMention(editor, plage, item) {
  if (!item || !mentionValide(item)) return false;
  const attrs = { type: item.type, id: item.id, libelle: item.libelle, empreinte: item.type === 'preuve' && item.empreinte ? item.empreinte : null };
  return editor
    .chain()
    .focus()
    .insertContentAt({ from: plage.from, to: plage.to }, [{ type: 'mention', attrs }, { type: 'text', text: ' ' }])
    .run();
}

export function remplacerParArobase(editor, pos) {
  const noeud = editor.state.doc.nodeAt(pos);
  if (!noeud || noeud.type.name !== 'mention') return false;
  const $pos = editor.state.doc.resolve(pos);
  const precedent = $pos.parent.textBetween(Math.max(0, $pos.parentOffset - 1), $pos.parentOffset, undefined, FEUILLE);
  const texte = precedent && !/\s/.test(precedent) ? ' @' : '@';
  return editor
    .chain()
    .focus()
    .insertContentAt({ from: pos, to: pos + noeud.nodeSize }, { type: 'text', text: texte })
    .run();
}

export const CommandeMention = Extension.create({
  name: 'commandeMention',

  addOptions() {
    return {
      obtenir: () => [],
      onEtat: () => {},
      executer: () => {},
      onTab: () => {},
      onFin: () => {},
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
        key: cleMention,
        view: (vue) => {
          recalculer(vue);
          return {
            update: (view) => recalculer(view),
            destroy: () => options.onEtat(null),
          };
        },
        props: {
          handleKeyDown: (view, event) => {
            if (!courant) return false;
            if (event.key === 'Escape') {
              ferme = courant.from;
              courant = null;
              publier(view);
              return true;
            }
            if (event.key === 'Tab' && !event.ctrlKey && !event.metaKey && !event.altKey) {
              options.onTab(event.shiftKey ? -1 : 1);
              return true;
            }
            const items = options.obtenir(courant.requete);
            if (!items.length) return false;
            if (event.key === 'ArrowDown') {
              if (index === items.length - 1) options.onFin();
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
              const choix = items[Math.min(index, items.length - 1)];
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

export default CommandeMention;
