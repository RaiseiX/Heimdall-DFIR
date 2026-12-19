import { Extension } from '@tiptap/core';
import { Plugin, PluginKey } from '@tiptap/pm/state';
import { Decoration, DecorationSet } from '@tiptap/pm/view';
import { numeroterTitres } from './compteursDocument.js';

const cle = new PluginKey('titresNumerotes');

export const TitresNumerotes = Extension.create({
  name: 'titresNumerotes',

  addOptions() {
    return { actif: null };
  },

  addProseMirrorPlugins() {
    const options = this.options;
    return [
      new Plugin({
        key: cle,
        props: {
          decorations: (state) => {
            if (typeof options.actif !== 'function' || options.actif() !== true) return null;
            const titres = [];
            state.doc.descendants((noeud, pos) => {
              if (noeud.type.name === 'heading') titres.push({ pos, taille: noeud.nodeSize, niveau: noeud.attrs.level });
              return noeud.type.name !== 'heading';
            });
            if (!titres.length) return null;
            const numeros = numeroterTitres(titres.map((titre) => titre.niveau));
            return DecorationSet.create(state.doc, titres.map((titre, i) => (
              Decoration.node(titre.pos, titre.pos + titre.taille, { 'data-numero-titre': numeros[i] })
            )));
          },
        },
      }),
    ];
  },
});

export default TitresNumerotes;
