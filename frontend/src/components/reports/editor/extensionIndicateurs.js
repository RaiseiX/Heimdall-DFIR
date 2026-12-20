import { Extension } from '@tiptap/core';
import { Plugin, PluginKey } from '@tiptap/pm/state';
import { Decoration, DecorationSet } from '@tiptap/pm/view';
import { trouverIndicateurs } from '../../../lib/neutralisation';
import { NOM_EXCEPTION } from '../collab/exceptionNeutralisation';

export const cleIndicateurs = new PluginKey('indicateurs');

export const CLASSE_INDICATEUR = 'fl-indicateur';
export const CLASSE_EXCEPTION = 'fl-indicateur fl-indicateur-exception';
const DELAI_DEFAUT_MS = 250;
const SEPARATEUR = '\n';
const MAX_PAR_BLOC = 500;

function aplatir(bloc, debut, schema) {
  const type = schema.marks[NOM_EXCEPTION];
  const code = schema.marks.code;
  const enBlocCode = bloc.type.name === 'codeBlock';
  const positions = [];
  const exceptions = [];
  const codes = [];
  let texte = '';
  bloc.forEach((enfant, decalage) => {
    const origine = debut + decalage;
    if (enfant.isText) {
      const marque = type ? enfant.marks.find((m) => m.type === type) : null;
      const enCode = enBlocCode || Boolean(code && enfant.marks.some((m) => m.type === code));
      for (let i = 0; i < enfant.text.length; i += 1) {
        positions.push(origine + i);
        exceptions.push(marque ? { valeur: marque.attrs.valeur, raison: marque.attrs.raison } : null);
        codes.push(enCode);
      }
      texte += enfant.text;
    } else {
      positions.push(origine);
      exceptions.push(null);
      codes.push(enBlocCode);
      texte += SEPARATEUR;
    }
  });
  return { texte, positions, exceptions, codes };
}

const memeException = (a, b) => Boolean(a) && Boolean(b) && a.valeur === b.valeur && a.raison === b.raison;

function exceptionExacte(plat, debut, fin, valeur) {
  const premiere = plat.exceptions[debut];
  if (!premiere || premiere.valeur !== valeur) return null;
  for (let i = debut; i < fin; i += 1) {
    if (!memeException(plat.exceptions[i], premiere)) return null;
  }
  if (debut > 0 && memeException(plat.exceptions[debut - 1], premiere)) return null;
  if (fin < plat.exceptions.length && memeException(plat.exceptions[fin], premiere)) return null;
  return premiere;
}

export function calculerIndicateurs(doc, { confiance = null } = {}) {
  const schema = doc.type.schema;
  const resultat = [];
  doc.descendants((noeud, pos) => {
    if (!noeud.isTextblock) return true;
    const plat = aplatir(noeud, pos + 1, schema);
    if (!plat.texte) return false;
    const options = confiance ? { confiance } : undefined;
    let compte = 0;
    trouverIndicateurs(plat.texte, options).some((trouve) => {
      const valeur = plat.texte.slice(trouve.debut, trouve.fin);
      if (valeur.includes(SEPARATEUR)) return false;
      const from = plat.positions[trouve.debut];
      const to = plat.positions[trouve.fin - 1] + 1;
      let enCode = false;
      for (let i = trouve.debut; i < trouve.fin; i += 1) if (plat.codes[i]) enCode = true;
      resultat.push({
        from,
        to,
        type: trouve.type,
        valeur,
        enCode,
        exception: exceptionExacte(plat, trouve.debut, trouve.fin, valeur),
      });
      compte += 1;
      return compte >= MAX_PAR_BLOC;
    });
    return false;
  });
  return resultat;
}

function etiquetteDom(texte) {
  const el = document.createElement('span');
  el.className = 'fl-indicateur-etiquette';
  el.setAttribute('contenteditable', 'false');
  el.textContent = texte;
  return el;
}

function construire(doc, options) {
  const confiance = options.confiance ? options.confiance() : null;
  const etiquette = options.etiquette ? options.etiquette() : '';
  const decorations = [];
  calculerIndicateurs(doc, { confiance }).forEach((i) => {
    decorations.push(Decoration.inline(i.from, i.to, {
      class: i.exception ? CLASSE_EXCEPTION : CLASSE_INDICATEUR,
      'data-indicateur': i.type,
    }, { indicateur: i }));
    if (i.exception && etiquette) {
      decorations.push(Decoration.widget(i.to, () => etiquetteDom(etiquette), { side: 1, key: `exception-${i.to}-${i.valeur}`, ignoreSelection: true }));
    }
  });
  return DecorationSet.create(doc, decorations);
}

function rectDe(view, from, to) {
  try {
    const a = view.coordsAtPos(from);
    const b = view.coordsAtPos(to);
    return { top: Math.min(a.top, b.top), bottom: Math.max(a.bottom, b.bottom), left: a.left, width: Math.max(0, b.right - a.left) };
  } catch {
    return { top: 0, bottom: 0, left: 0, width: 0 };
  }
}

export const ExtensionIndicateurs = Extension.create({
  name: 'indicateurs',

  addOptions() {
    return { confiance: null, etiquette: null, surClic: null, delai: DELAI_DEFAUT_MS };
  },

  addProseMirrorPlugins() {
    const options = this.options;
    return [new Plugin({
      key: cleIndicateurs,
      state: {
        init: () => DecorationSet.empty,
        apply(tr, ensemble) {
          if (tr.getMeta(cleIndicateurs)) return construire(tr.doc, options);
          return tr.docChanged ? ensemble.map(tr.mapping, tr.doc) : ensemble;
        },
      },
      props: {
        decorations(state) {
          return cleIndicateurs.getState(state);
        },
        handleClick(view, pos, event) {
          if (!options.surClic) return false;
          const cible = event && event.target;
          if (!cible || !cible.closest || !cible.closest('.fl-indicateur')) return false;
          const ensemble = cleIndicateurs.getState(view.state);
          const trouve = ensemble.find(pos, pos).find((d) => d.spec && d.spec.indicateur && d.from <= pos && pos <= d.to);
          if (!trouve) return false;
          const i = trouve.spec.indicateur;
          options.surClic({ ...i, rect: rectDe(view, i.from, i.to) });
          return true;
        },
      },
      view(vue) {
        let minuteur = null;
        const planifier = () => {
          clearTimeout(minuteur);
          minuteur = setTimeout(() => {
            minuteur = null;
            if (!vue.dom || !vue.dom.isConnected) return;
            vue.dispatch(vue.state.tr.setMeta(cleIndicateurs, true).setMeta('addToHistory', false));
          }, options.delai);
        };
        planifier();
        return {
          update(v, precedent) {
            if (v.state.doc !== precedent.doc) planifier();
          },
          destroy() { clearTimeout(minuteur); },
        };
      },
    })];
  },
});

export function rafraichirIndicateurs(editor) {
  if (!editor || editor.isDestroyed) return;
  editor.view.dispatch(editor.state.tr.setMeta(cleIndicateurs, true).setMeta('addToHistory', false));
}
