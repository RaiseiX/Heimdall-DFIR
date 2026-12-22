import { Node } from '@tiptap/core';
import { NodeSelection, Plugin, PluginKey } from '@tiptap/pm/state';
import { blockInsertionPoint } from './restrictedPassage.js';
import { Decoration, DecorationSet } from '@tiptap/pm/view';
import { legendeNettoyee } from './tableauxRapport.js';

export const EMPREINTE_IMAGE = /^[0-9a-f]{64}$/;
export const LARGEUR_MIN = 10;
export const LARGEUR_MAX = 100;
export const ALIGNEMENTS_IMAGE = ['gauche', 'droite'];

const cleNumerotation = new PluginKey('numerotationImages');
const META_RAFRAICHIR = 'numerotationRapport';

export const empreinteValide = (valeur) => typeof valeur === 'string' && EMPREINTE_IMAGE.test(valeur);
export const largeurValide = (valeur) => Number.isInteger(valeur) && valeur >= LARGEUR_MIN && valeur <= LARGEUR_MAX;
export const alignementValide = (valeur) => ALIGNEMENTS_IMAGE.includes(valeur);

function largeurDe(texte) {
  if (typeof texte !== 'string' || !/^\d{1,3}$/.test(texte)) return null;
  const n = Number(texte);
  return largeurValide(n) ? n : null;
}

export function attributsImage(brut) {
  const source = brut && typeof brut === 'object' ? brut : {};
  const attrs = { sha256: empreinteValide(source.sha256) ? source.sha256 : null, largeur: null, alignement: null, legende: null };
  if (largeurValide(source.largeur) && source.largeur !== LARGEUR_MAX) attrs.largeur = source.largeur;
  if (alignementValide(source.alignement)) attrs.alignement = source.alignement;
  attrs.legende = legendeNettoyee(source.legende);
  return attrs;
}

export function compterFigures(fragment) {
  if (!fragment || typeof fragment.toArray !== 'function') return 0;
  const enfants = fragment.toArray().flatMap((enfant) => (enfant.nodeName === 'restrictedPassage' ? enfant.toArray() : [enfant]));
  return enfants.filter((enfant) => (
    enfant.nodeName === 'image' && typeof enfant.getAttribute === 'function' && legendeNettoyee(enfant.getAttribute('legende'))
  )).length;
}

export function rafraichirNumerotation(editor) {
  if (!editor || editor.isDestroyed) return;
  editor.view.dispatch(editor.state.tr.setMeta(META_RAFRAICHIR, true).setMeta('addToHistory', false));
}

export function imageDeSelection(state) {
  const { selection } = state;
  if (selection instanceof NodeSelection && selection.node.type.name === 'image') {
    return { noeud: selection.node, pos: selection.from };
  }
  return null;
}

function modifier(changer) {
  return ({ state, tr, dispatch }) => {
    const cible = imageDeSelection(state);
    if (!cible) return false;
    const suivants = changer(cible.noeud.attrs);
    if (!suivants) return false;
    if (dispatch) {
      tr.setNodeMarkup(cible.pos, undefined, { ...cible.noeud.attrs, ...suivants });
      dispatch(tr);
    }
    return true;
  };
}

export const ImageRapport = Node.create({
  name: 'image',
  atom: true,
  selectable: true,
  draggable: true,

  addOptions() {
    return { caseId: null, libelle: '', vue: null, decalage: null };
  },

  addAttributes() {
    const attribut = () => ({ default: null, renderHTML: () => ({}), parseHTML: () => null });
    return { sha256: attribut(), largeur: attribut(), alignement: attribut(), legende: attribut() };
  },

  parseHTML() {
    const dossier = this.options.caseId ? String(this.options.caseId) : null;
    return [
      {
        tag: 'img[data-image-rapport]',
        getAttrs: (element) => {
          if (!dossier || element.getAttribute('data-dossier') !== dossier) return false;
          const attrs = attributsImage({
            sha256: element.getAttribute('data-sha256'),
            largeur: largeurDe(element.getAttribute('data-largeur')),
            alignement: element.getAttribute('data-alignement'),
            legende: element.getAttribute('data-legende'),
          });
          return attrs.sha256 ? attrs : false;
        },
      },
    ];
  },

  renderHTML({ node }) {
    const attrs = attributsImage(node.attrs);
    const sortie = { class: 'fl-image-rapport', 'data-image-rapport': '', 'data-sha256': attrs.sha256 || '' };
    if (this.options.caseId) sortie['data-dossier'] = String(this.options.caseId);
    if (attrs.largeur) sortie['data-largeur'] = String(attrs.largeur);
    if (attrs.alignement) sortie['data-alignement'] = attrs.alignement;
    if (attrs.legende) sortie['data-legende'] = attrs.legende;
    return ['img', sortie];
  },

  renderText({ node }) {
    return legendeNettoyee(node.attrs.legende) || '';
  },

  addNodeView() {
    return this.options.vue || null;
  },

  addCommands() {
    return {
      insererImage: (brut) => ({ state, tr, dispatch }) => {
        const attrs = attributsImage(brut);
        if (!attrs.sha256) return false;
        const { $to } = state.selection;
        const { pos, end } = blockInsertionPoint($to);
        const image = state.schema.nodes.image.create(attrs);
        const paragraphe = state.schema.nodes.paragraph;
        const enFin = pos >= end;
        const noeuds = enFin && paragraphe ? [image, paragraphe.createAndFill()] : [image];
        if (dispatch) {
          tr.insert(pos, noeuds);
          tr.setSelection(NodeSelection.create(tr.doc, pos));
          dispatch(tr.scrollIntoView());
        }
        return true;
      },
      definirLargeurImage: (valeur) => (props) => {
        if (!largeurValide(valeur)) return false;
        return modifier(() => ({ largeur: valeur === LARGEUR_MAX ? null : valeur }))(props);
      },
      definirAlignementImage: (valeur) => (props) => {
        if (valeur !== null && !alignementValide(valeur)) return false;
        return modifier(() => ({ alignement: valeur }))(props);
      },
      definirLegendeImage: (texte) => (props) => {
        const legende = legendeNettoyee(texte);
        return legende ? modifier(() => ({ legende }))(props) : false;
      },
      retirerLegendeImage: () => (props) => modifier(() => ({ legende: null }))(props),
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
              if (noeud.type.name !== 'image') return noeud.type.name === 'restrictedPassage';
              const legende = legendeNettoyee(noeud.attrs.legende);
              if (!legende) return false;
              numero += 1;
              decorations.push(Decoration.node(pos, pos + noeud.nodeSize, {
                'data-figure': String(numero),
                'data-libelle': libelle,
                'data-legende': legende,
              }));
              return false;
            });
            return decorations.length ? DecorationSet.create(state.doc, decorations) : null;
          },
        },
      }),
    ];
  },
});

export default ImageRapport;
