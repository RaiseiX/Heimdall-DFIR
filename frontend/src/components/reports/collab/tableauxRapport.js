import { Extension } from '@tiptap/core';
import { CellSelection } from '@tiptap/pm/tables';
import { Plugin, PluginKey } from '@tiptap/pm/state';
import { Decoration, DecorationSet } from '@tiptap/pm/view';

export const PALETTE_TAILLE = 12;
export const LEGENDE_MAX = 300;

const CELLULES = ['tableCell', 'tableHeader'];
const INVISIBLES = new RegExp('[\\u0000-\\u001F\\u007F-\\u009F\\u200B-\\u200F\\u202A-\\u202E\\u2066-\\u2069\\uFEFF]', 'g');
const cleNumerotation = new PluginKey('numerotationTableaux');

export const fondValide = (valeur) => Number.isInteger(valeur) && valeur >= 0 && valeur < PALETTE_TAILLE;

export function legendeNettoyee(valeur) {
  if (typeof valeur !== 'string') return null;
  const nette = valeur.replace(INVISIBLES, '').trim().slice(0, LEGENDE_MAX).trim();
  return nette || null;
}

function cellulesVisees(state) {
  const { selection } = state;
  const trouvees = [];
  if (selection instanceof CellSelection) {
    selection.forEachCell((noeud, pos) => trouvees.push({ noeud, pos }));
    return trouvees;
  }
  const { $from } = selection;
  for (let d = $from.depth; d > 0; d -= 1) {
    const noeud = $from.node(d);
    if (CELLULES.includes(noeud.type.name)) {
      trouvees.push({ noeud, pos: $from.before(d) });
      break;
    }
  }
  return trouvees;
}

function tableDe(state) {
  const { $from } = state.selection;
  for (let d = $from.depth; d > 0; d -= 1) {
    const noeud = $from.node(d);
    if (noeud.type.name === 'table') return { noeud, pos: $from.before(d) };
  }
  return null;
}

function poserFond(valeur) {
  return ({ state, tr, dispatch }) => {
    const cellules = cellulesVisees(state);
    if (cellules.length === 0) return false;
    if (dispatch) {
      cellules.forEach(({ noeud, pos }) => {
        if (noeud.attrs.fond === valeur) return;
        tr.setNodeMarkup(pos, undefined, { ...noeud.attrs, fond: valeur });
      });
      dispatch(tr);
    }
    return true;
  };
}

function poserLegende(valeur) {
  return ({ state, tr, dispatch }) => {
    const table = tableDe(state);
    if (!table) return false;
    if (dispatch) {
      if (table.noeud.attrs.legende !== valeur) tr.setNodeMarkup(table.pos, undefined, { ...table.noeud.attrs, legende: valeur });
      dispatch(tr);
    }
    return true;
  };
}

export function compterTableaux(noeud) {
  if (!noeud || typeof noeud.toArray !== 'function') return 0;
  let total = 0;
  noeud.toArray().forEach((enfant) => {
    if (typeof enfant.nodeName !== 'string' || typeof enfant.getAttribute !== 'function') return;
    if (enfant.nodeName === 'table') {
      if (legendeNettoyee(enfant.getAttribute('legende'))) total += 1;
      return;
    }
    total += compterTableaux(enfant);
  });
  return total;
}

export function fondDeSelection(state) {
  const cellules = cellulesVisees(state);
  if (cellules.length === 0) return null;
  const premier = cellules[0].noeud.attrs.fond;
  return fondValide(premier) ? premier : null;
}

export function legendeDeSelection(state) {
  const table = tableDe(state);
  return table ? legendeNettoyee(table.noeud.attrs.legende) : null;
}

export const TableauxRapport = Extension.create({
  name: 'tableauxRapport',

  addOptions() {
    return { libelle: '', decalage: null };
  },

  addGlobalAttributes() {
    return [
      {
        types: CELLULES,
        attributes: {
          fond: {
            default: null,
            parseHTML: (element) => {
              const texte = element.getAttribute('data-fond');
              if (texte === null || !/^\d{1,2}$/.test(texte)) return null;
              return fondValide(Number(texte)) ? Number(texte) : null;
            },
            renderHTML: (attributs) => (fondValide(attributs.fond) ? { 'data-fond': String(attributs.fond) } : {}),
          },
        },
      },
      {
        types: ['table'],
        attributes: {
          legende: {
            default: null,
            parseHTML: (element) => legendeNettoyee(element.getAttribute('data-legende')),
            renderHTML: (attributs) => {
              const legende = legendeNettoyee(attributs.legende);
              return legende ? { 'data-legende': legende } : {};
            },
          },
        },
      },
    ];
  },

  addCommands() {
    return {
      definirFond: (valeur) => (props) => (fondValide(valeur) ? poserFond(valeur)(props) : false),
      retirerFond: () => (props) => poserFond(null)(props),
      definirLegende: (texte) => (props) => {
        const legende = legendeNettoyee(texte);
        return legende ? poserLegende(legende)(props) : false;
      },
      retirerLegende: () => (props) => poserLegende(null)(props),
    };
  },

  addProseMirrorPlugins() {
    const libelle = this.options.libelle || '';
    const decalage = () => {
      const valeur = typeof this.options.decalage === 'function' ? this.options.decalage() : 0;
      return Number.isInteger(valeur) && valeur > 0 ? valeur : 0;
    };
    return [
      new Plugin({
        key: cleNumerotation,
        props: {
          decorations: (state) => {
            const decorations = [];
            let numero = decalage();
            state.doc.descendants((noeud, pos) => {
              if (noeud.type.name !== 'table') return true;
              const legende = legendeNettoyee(noeud.attrs.legende);
              if (legende) {
                numero += 1;
                decorations.push(Decoration.node(pos, pos + noeud.nodeSize, {
                  class: 'fl-table-legende',
                  'data-legende': legende,
                  'data-tableau': String(numero),
                  'data-libelle': libelle,
                }));
              }
              return false;
            });
            return decorations.length ? DecorationSet.create(state.doc, decorations) : null;
          },
        },
      }),
    ];
  },
});

export default TableauxRapport;
