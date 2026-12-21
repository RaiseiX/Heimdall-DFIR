import { Extension } from '@tiptap/core';
import { Plugin, PluginKey, TextSelection } from '@tiptap/pm/state';
import { ReplaceStep, AddMarkStep, RemoveMarkStep } from '@tiptap/pm/transform';
import { Fragment } from '@tiptap/pm/model';
import { ySyncPluginKey } from '@tiptap/y-tiptap';
import { NOM_SUGGESTION, genererIdSuggestion, marqueSuggestionDe } from '../collab/suggestionRapport';

export const cleSuggestion = new PluginKey('modeSuggestion');

export const META_REECRIT = 'suggestionReecrit';
export const MARQUES_PERMISES = new Set(['bold', 'italic', 'underline', 'strike', 'superscript', 'subscript']);

const lire = (valeur) => (typeof valeur === 'function' ? valeur() : valeur);
const minuscule = (v) => (typeof v === 'string' ? v.toLowerCase() : '');

const LIBRE = { genre: 'libre' };
const BLOQUE = { genre: 'bloque', raison: 'structure' };
const BLOQUE_AUTRUI = { genre: 'bloque', raison: 'autrui' };

function estDistante(tr) {
  const meta = tr.getMeta(ySyncPluginKey);
  if (meta && meta.isChangeOrigin) return true;
  if (tr.getMeta('addToHistory') === false) return true;
  if (tr.getMeta('appendedTransaction')) return true;
  return tr.getMeta(META_REECRIT) === true;
}

function propre(valeur, auteur, type) {
  return Boolean(valeur) && valeur.t === type && minuscule(valeur.auteur) === auteur;
}

function marquesSimples(noeud) {
  return noeud.marks.filter((m) => MARQUES_PERMISES.has(m.type.name));
}

function verifierMarques(state, tr, auteur) {
  const type = state.schema.marks[NOM_SUGGESTION];
  for (const etape of tr.steps) {
    if (!(etape instanceof AddMarkStep || etape instanceof RemoveMarkStep)) return BLOQUE;
    if (!MARQUES_PERMISES.has(etape.mark.type.name)) return BLOQUE;
    let sur = etape.from < etape.to;
    state.doc.nodesBetween(etape.from, etape.to, (noeud) => {
      if (!sur) return false;
      if (noeud.isText) {
        if (!propre(marqueSuggestionDe(noeud), auteur, 'ajout')) sur = false;
        return false;
      }
      if (noeud.isInline) sur = false;
      return true;
    });
    if (!sur || !type) return BLOQUE;
  }
  return LIBRE;
}

function parcourirTexte(parent, debutParent, de, a) {
  const morceaux = [];
  let valide = true;
  parent.forEach((enfant, decalage) => {
    const debut = debutParent + decalage;
    const fin = debut + enfant.nodeSize;
    if (fin <= de || debut >= a) return;
    if (!enfant.isText) {
      valide = false;
      return;
    }
    morceaux.push({ noeud: enfant, de: Math.max(debut, de), a: Math.min(fin, a) });
  });
  return valide ? morceaux : null;
}

function reecrire(state, tr, auteur, genererId) {
  const type = state.schema.marks[NOM_SUGGESTION];
  if (!type) return BLOQUE;
  const etape = tr.steps[0];
  const { from, to, slice } = etape;
  const doc = state.doc;
  if (to > doc.content.size || from > to) return BLOQUE;
  const $de = doc.resolve(from);
  const $a = doc.resolve(to);
  if (!$de.sameParent($a) || !$de.parent.inlineContent || !$de.parent.type.allowsMarkType(type)) return BLOQUE;
  const inseres = [];
  let longueur = 0;
  let plat = true;
  slice.content.forEach((noeud) => {
    if (!noeud.isText) plat = false;
    else {
      inseres.push(noeud);
      longueur += noeud.nodeSize;
    }
  });
  if (!plat) return BLOQUE;
  if (longueur === 0 && from === to) return LIBRE;

  const morceaux = from < to ? parcourirTexte($de.parent, $de.start(), from, to) : [];
  if (morceaux === null) return BLOQUE;

  const aSupprimer = [];
  const aRetirer = [];
  let idRetrait = null;
  for (const m of morceaux) {
    const valeur = marqueSuggestionDe(m.noeud);
    if (m.noeud.marks.some((x) => x.type !== type && x.type.excludes(type))) return BLOQUE;
    if (valeur === null) {
      if (m.noeud.marks.some((x) => x.type === type)) return BLOQUE;
      aRetirer.push(m);
    } else if (propre(valeur, auteur, 'ajout')) {
      aSupprimer.push(m);
    } else if (propre(valeur, auteur, 'retrait') && idRetrait === null) {
      idRetrait = valeur.id;
    }
  }
  if (aRetirer.length > 0 && idRetrait === null) {
    const avant = marqueSuggestionDe($de.nodeBefore);
    const apres = marqueSuggestionDe($a.nodeAfter);
    if (propre(avant, auteur, 'retrait')) idRetrait = avant.id;
    else if (propre(apres, auteur, 'retrait')) idRetrait = apres.id;
    else idRetrait = genererId();
  }

  const cible = state.tr;
  let idAjout = null;
  if (longueur > 0) {
    const precedent = $a.nodeBefore;
    if (precedent && precedent.isText && precedent.marks.some((x) => x.type === type) && !propre(marqueSuggestionDe(precedent), auteur, 'ajout') && !propre(marqueSuggestionDe(precedent), auteur, 'retrait')) return BLOQUE_AUTRUI;
    const avant = marqueSuggestionDe($a.nodeBefore);
    const apres = marqueSuggestionDe($a.nodeAfter);
    if (propre(avant, auteur, 'ajout')) idAjout = avant.id;
    else if (propre(apres, auteur, 'ajout')) idAjout = apres.id;
    else idAjout = genererId();
    const marque = type.create({ t: 'ajout', id: idAjout, auteur });
    const noeuds = inseres.map((n) => state.schema.text(n.text, marque.addToSet(marquesSimples(n))));
    cible.insert(to, Fragment.from(noeuds));
  }
  const modifs = [
    ...aRetirer.map((m) => ({ ...m, action: 'retrait' })),
    ...aSupprimer.map((m) => ({ ...m, action: 'suppression' })),
  ].sort((x, y) => y.de - x.de);
  const marqueRetrait = idRetrait ? type.create({ t: 'retrait', id: idRetrait, auteur }) : null;
  for (const m of modifs) {
    if (m.action === 'retrait') cible.addMark(m.de, m.a, marqueRetrait);
    else cible.delete(m.de, m.a);
  }

  const selection = state.selection;
  let position;
  if (longueur > 0) position = cible.mapping.map(to, 1);
  else if (selection.empty && selection.head === from) position = cible.mapping.map(to, -1);
  else position = cible.mapping.map(from, -1);
  cible.setSelection(TextSelection.near(cible.doc.resolve(Math.min(position, cible.doc.content.size))));
  cible.setMeta(META_REECRIT, true);
  if (tr.getMeta('uiEvent')) cible.setMeta('uiEvent', tr.getMeta('uiEvent'));
  if (tr.scrolledIntoView) cible.scrollIntoView();
  return { genre: 'reecrire', tr: cible };
}

export function analyserTransaction(state, tr, { auteur, genererId = genererIdSuggestion } = {}) {
  if (!tr.docChanged || estDistante(tr)) return LIBRE;
  const moi = minuscule(auteur);
  if (moi === '') return BLOQUE;
  const remplacements = tr.steps.filter((s) => s instanceof ReplaceStep);
  if (remplacements.length === 0) return verifierMarques(state, tr, moi);
  if (tr.steps.length !== 1) return BLOQUE;
  return reecrire(state, tr, moi, genererId);
}

export const ExtensionSuggestion = Extension.create({
  name: 'modeSuggestion',

  addOptions() {
    return { actif: false, auteur: null, surRefus: null, genererId: null };
  },

  addProseMirrorPlugins() {
    const options = this.options;
    const contexte = () => ({ auteur: lire(options.auteur), genererId: options.genererId || genererIdSuggestion });
    const refuser = (raison) => { if (typeof options.surRefus === 'function') options.surRefus(raison); };
    return [
      new Plugin({
        key: cleSuggestion,
        filterTransaction(tr, state) {
          if (!lire(options.actif)) return true;
          const verdict = analyserTransaction(state, tr, contexte());
          if (verdict.genre === 'libre') return true;
          if (verdict.genre === 'bloque') refuser(verdict.raison);
          return false;
        },
        view(vue) {
          const original = vue.dispatch;
          vue.dispatch = (tr) => {
            if (!lire(options.actif) || vue.isDestroyed) return original.call(vue, tr);
            const verdict = analyserTransaction(vue.state, tr, contexte());
            if (verdict.genre === 'libre') return original.call(vue, tr);
            if (verdict.genre === 'bloque') {
              refuser(verdict.raison);
              return undefined;
            }
            return original.call(vue, verdict.tr);
          };
          return {
            destroy() {
              vue.dispatch = original;
            },
          };
        },
      }),
    ];
  },
});

export default ExtensionSuggestion;
