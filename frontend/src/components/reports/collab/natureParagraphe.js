import { Extension } from '@tiptap/core';
import { Plugin, PluginKey } from '@tiptap/pm/state';
import { Decoration, DecorationSet } from '@tiptap/pm/view';

export const NATURES = ['constat', 'interpretation', 'hypothese'];
export const CONFIANCES = ['faible', 'moyenne', 'elevee'];

const PARENTS_EXCLUS = new Set(['tableCell', 'tableHeader']);

export const natureValide = (valeur) => (NATURES.includes(valeur) ? valeur : null);
export const confianceValide = (valeur) => (CONFIANCES.includes(valeur) ? valeur : null);
export const natureAvecConfiance = (nature) => nature === 'interpretation' || nature === 'hypothese';

export const cleRepere = new PluginKey('repereNature');

function paragraphesDe(state) {
  const { from, to } = state.selection;
  const trouves = [];
  state.doc.nodesBetween(from, to, (noeud, pos, parent) => {
    if (noeud.type.name !== 'paragraph') return true;
    if (!parent || !PARENTS_EXCLUS.has(parent.type.name)) trouves.push({ noeud, pos });
    return false;
  });
  return trouves;
}

export function natureDeSelection(state) {
  const premier = paragraphesDe(state)[0];
  if (!premier) return { applicable: false, nature: null, confiance: null };
  return {
    applicable: true,
    nature: natureValide(premier.noeud.attrs.nature),
    confiance: confianceValide(premier.noeud.attrs.confiance),
  };
}

function decorations(doc, libelle) {
  if (typeof libelle !== 'function') return DecorationSet.empty;
  const liste = [];
  doc.descendants((noeud, pos) => {
    if (noeud.type.name !== 'paragraph') return noeud.childCount > 0;
    const nature = natureValide(noeud.attrs.nature);
    if (nature) {
      const confiance = natureAvecConfiance(nature) ? confianceValide(noeud.attrs.confiance) : null;
      const texte = libelle(nature, confiance);
      if (texte) liste.push(Decoration.node(pos, pos + noeud.nodeSize, { 'data-repere': String(texte) }));
    }
    return false;
  });
  return DecorationSet.create(doc, liste);
}

export const NatureParagraphe = Extension.create({
  name: 'natureParagraphe',

  addOptions() {
    return { libelle: null };
  },

  addGlobalAttributes() {
    return [
      {
        types: ['paragraph'],
        attributes: {
          nature: {
            default: null,
            keepOnSplit: false,
            parseHTML: (element) => natureValide(element.getAttribute('data-nature')),
            renderHTML: (attributs) => {
              const nature = natureValide(attributs.nature);
              return nature ? { 'data-nature': nature } : {};
            },
          },
          confiance: {
            default: null,
            keepOnSplit: false,
            parseHTML: (element) => confianceValide(element.getAttribute('data-confiance')),
            renderHTML: (attributs) => {
              const confiance = confianceValide(attributs.confiance);
              return confiance ? { 'data-confiance': confiance } : {};
            },
          },
        },
      },
    ];
  },

  addCommands() {
    const appliquer = (transformer) => () => ({ state, tr, dispatch }) => {
      let change = false;
      paragraphesDe(state).forEach(({ noeud, pos }) => {
        const attrs = transformer(noeud.attrs);
        if (!attrs) return;
        if (attrs.nature === noeud.attrs.nature && attrs.confiance === noeud.attrs.confiance) return;
        tr.setNodeMarkup(pos, undefined, { ...noeud.attrs, ...attrs });
        change = true;
      });
      if (change && dispatch) dispatch(tr);
      return change;
    };
    return {
      definirNature: (nature) => {
        if (nature !== null && !natureValide(nature)) return () => false;
        return appliquer((attrs) => ({
          nature,
          confiance: natureAvecConfiance(nature) ? confianceValide(attrs.confiance) : null,
        }))();
      },
      definirConfiance: (confiance) => {
        if (confiance !== null && !confianceValide(confiance)) return () => false;
        return appliquer((attrs) => (natureAvecConfiance(natureValide(attrs.nature)) ? { nature: attrs.nature, confiance } : null))();
      },
    };
  },

  addProseMirrorPlugins() {
    const options = this.options;
    return [new Plugin({
      key: cleRepere,
      state: {
        init: (_, { doc }) => decorations(doc, options.libelle),
        apply: (tr, ancien) => (tr.docChanged ? decorations(tr.doc, options.libelle) : ancien),
      },
      props: {
        decorations(state) {
          return cleRepere.getState(state);
        },
      },
    })];
  },
});

export default NatureParagraphe;
