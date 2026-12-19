import { Node } from '@tiptap/core';
import { NodeSelection, Plugin, PluginKey } from '@tiptap/pm/state';
import { Decoration, DecorationSet } from '@tiptap/pm/view';

export const NOTE_MAX = 1000;
export const NOTES_MAX = 200;

const INVISIBLES = new RegExp('[\\u0000-\\u001F\\u007F-\\u009F\\u200B-\\u200F\\u202A-\\u202E\\u2066-\\u2069\\uFEFF]', 'g');
const SAUTS = new RegExp('[\\r\\n\\t\\u2028\\u2029]+', 'g');
const cleNumerotation = new PluginKey('numerotationNotes');
const cleFiltre = new PluginKey('notesHorsTitre');

export function noteNettoyee(valeur) {
  if (typeof valeur !== 'string') return null;
  const nette = valeur.replace(SAUTS, ' ').replace(INVISIBLES, '').trim();
  if (!nette || nette.length > NOTE_MAX) return null;
  return nette;
}

export function compterNotes(noeud) {
  if (!noeud || typeof noeud.toArray !== 'function') return 0;
  let total = 0;
  noeud.toArray().forEach((enfant) => {
    if (typeof enfant.nodeName !== 'string') return;
    if (enfant.nodeName === 'footnote') {
      total += 1;
      return;
    }
    total += compterNotes(enfant);
  });
  return total;
}

export function noteDeSelection(state) {
  const { selection } = state;
  if (selection instanceof NodeSelection && selection.node.type.name === 'footnote') {
    return { noeud: selection.node, pos: selection.from };
  }
  return null;
}

function totalNotes(doc) {
  let total = 0;
  doc.descendants((noeud) => {
    if (noeud.type.name === 'footnote') total += 1;
    return true;
  });
  return total;
}

export const NoteBasPage = Node.create({
  name: 'footnote',
  group: 'inline',
  inline: true,
  atom: true,
  selectable: true,
  draggable: false,

  addOptions() {
    return { libelle: '', decalage: null, onOuvrir: null };
  },

  addAttributes() {
    return { texte: { default: '', renderHTML: () => ({}), parseHTML: () => null } };
  },

  parseHTML() {
    return [
      {
        tag: 'sup[data-note-rapport]',
        priority: 100,
        getAttrs: (element) => {
          const texte = noteNettoyee(element.getAttribute('data-texte'));
          return texte ? { texte } : false;
        },
      },
    ];
  },

  renderHTML({ node }) {
    const texte = noteNettoyee(node.attrs.texte) || '';
    return ['sup', { class: 'fl-note-rapport', 'data-note-rapport': '', 'data-texte': texte }];
  },

  renderText({ node }) {
    return ` [note : ${noteNettoyee(node.attrs.texte) || ''}]`;
  },

  addCommands() {
    const decalage = () => {
      const valeur = typeof this.options.decalage === 'function' ? this.options.decalage() : 0;
      return Number.isInteger(valeur) && valeur > 0 ? valeur : 0;
    };
    return {
      insererNote: (texte) => ({ state, tr, dispatch }) => {
        const nette = noteNettoyee(texte);
        if (!nette) return false;
        const { $to } = state.selection;
        if ($to.parent.type.name !== 'paragraph') return false;
        if (decalage() + totalNotes(state.doc) >= NOTES_MAX) return false;
        if (dispatch) {
          tr.insert($to.pos, state.schema.nodes.footnote.create({ texte: nette }));
          dispatch(tr.scrollIntoView());
        }
        return true;
      },
      modifierNote: (texte) => ({ state, tr, dispatch }) => {
        const nette = noteNettoyee(texte);
        const cible = noteDeSelection(state);
        if (!nette || !cible) return false;
        if (dispatch) {
          tr.setNodeMarkup(cible.pos, undefined, { ...cible.noeud.attrs, texte: nette });
          dispatch(tr);
        }
        return true;
      },
      retirerNote: () => ({ state, tr, dispatch }) => {
        const cible = noteDeSelection(state);
        if (!cible) return false;
        if (dispatch) {
          tr.delete(cible.pos, cible.pos + cible.noeud.nodeSize);
          dispatch(tr);
        }
        return true;
      },
    };
  },

  addProseMirrorPlugins() {
    const libelle = this.options.libelle || '';
    const editor = this.editor;
    const options = this.options;
    const decalage = () => {
      const valeur = typeof options.decalage === 'function' ? options.decalage() : 0;
      return Number.isInteger(valeur) && valeur > 0 ? valeur : 0;
    };
    const ouvrir = (view, pos, noeud) => {
      if (typeof options.onOuvrir !== 'function') return;
      const element = view.nodeDOM(pos);
      options.onOuvrir({ editor, pos, texte: noeud.attrs.texte, ancre: element && element.nodeType === 1 ? element : null });
    };
    return [
      new Plugin({
        key: cleNumerotation,
        props: {
          decorations: (state) => {
            const decorations = [];
            let numero = decalage();
            state.doc.descendants((noeud, pos) => {
              if (noeud.type.name !== 'footnote') return true;
              numero += 1;
              decorations.push(Decoration.node(pos, pos + noeud.nodeSize, {
                'data-note-numero': String(numero),
                role: 'doc-noteref',
                'aria-label': `${libelle} ${numero}`.trim(),
                title: noeud.attrs.texte || '',
              }));
              return false;
            });
            return decorations.length ? DecorationSet.create(state.doc, decorations) : null;
          },
          handleClickOn: (view, pos, noeud, posNoeud) => {
            if (noeud.type.name !== 'footnote' || !view.editable) return false;
            view.dispatch(view.state.tr.setSelection(NodeSelection.create(view.state.doc, posNoeud)));
            ouvrir(view, posNoeud, noeud);
            return true;
          },
          handleKeyDown: (view, event) => {
            if (event.key !== 'Enter' || !view.editable) return false;
            const cible = noteDeSelection(view.state);
            if (!cible) return false;
            event.preventDefault();
            ouvrir(view, cible.pos, cible.noeud);
            return true;
          },
        },
      }),
      new Plugin({
        key: cleFiltre,
        appendTransaction: (transactions, avant, apres) => {
          if (!transactions.some((tr) => tr.docChanged)) return null;
          const retraits = [];
          apres.doc.descendants((noeud, pos, parent) => {
            if (noeud.type.name === 'footnote' && parent && parent.type.name === 'heading') {
              retraits.push([pos, pos + noeud.nodeSize]);
            }
            return true;
          });
          if (!retraits.length) return null;
          const tr = apres.tr;
          retraits.reverse().forEach(([de, a]) => tr.delete(de, a));
          return tr;
        },
      }),
    ];
  },
});

export default NoteBasPage;
