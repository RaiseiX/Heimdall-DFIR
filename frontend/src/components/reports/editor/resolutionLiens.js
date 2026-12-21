import { Extension } from '@tiptap/core';
import { Plugin, PluginKey } from '@tiptap/pm/state';
import { Decoration, DecorationSet } from '@tiptap/pm/view';
import { plagesSource, liensSur, cleRef } from '../collab/lienSource';

export const cleResolutionLiens = new PluginKey('resolutionLiens');

export const LOT_LIENS_MAX = 200;
const DELAI_MS = 800;
const TTL_MS = 5 * 60 * 1000;
const ATTENTE_DEFAUT_MS = 1000;
const ATTENTE_MAX_MS = 5000;
const BACKOFF_BASE_MS = 2000;
const BACKOFF_MAX_MS = 60000;
const STATUTS = ['a_jour', 'a_reverifier', 'deplacee', 'supprimee', 'introuvable', 'hors_dossier'];

function normaliser(r) {
  if (r.statut !== 'hors_dossier') return r;
  const { actuel, changements, ...reste } = r;
  return { ...reste, statut: 'introuvable' };
}

function attente(erreur) {
  const h = erreur && erreur.response && erreur.response.headers;
  const brut = h ? (h['retry-after'] ?? (typeof h.get === 'function' ? h.get('retry-after') : undefined)) : undefined;
  const secondes = Number(brut);
  if (!Number.isFinite(secondes) || secondes <= 0) return ATTENTE_DEFAUT_MS;
  return Math.min(secondes * 1000, ATTENTE_MAX_MS);
}

function etiquetteDom(texte) {
  const el = document.createElement('span');
  el.className = 'fl-source-etiquette';
  el.setAttribute('contenteditable', 'false');
  el.textContent = texte;
  return el;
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

export const ResolutionLiens = Extension.create({
  name: 'resolutionLiens',

  addOptions() {
    return {
      caseId: () => null,
      resoudre: async () => ({ resolutions: [] }),
      etiquettes: () => ({}),
      surEtat: () => {},
      onClic: () => {},
      delaiMs: DELAI_MS,
      ttlMs: TTL_MS,
    };
  },

  addStorage() {
    return { lire: () => null };
  },

  addProseMirrorPlugins() {
    const options = this.options;
    const stockage = this.storage;
    const cache = new Map();
    const enCours = new Set();
    let minuteur = null;
    let vueCourante = null;
    let ouverte = false;
    let etat = { erreur: null, chargement: false, n: 0 };
    let relances429 = 0;
    let echecs = 0;
    let prochainEssai = 0;

    const lireEntree = (ref) => {
      const entree = cache.get(cleRef(ref));
      if (!entree) return null;
      if (etat.erreur !== null && Date.now() - entree.at >= options.ttlMs) return null;
      return entree;
    };

    stockage.lire = lireEntree;

    const publier = (partiel) => {
      etat = { ...etat, ...partiel, n: etat.n + 1 };
      options.surEtat(etat);
    };

    const construire = (doc) => {
      const etiquettes = options.etiquettes() || {};
      const decorations = [];
      for (const plage of plagesSource(doc)) {
        const entrees = plage.refs.map((r) => lireEntree(r));
        const aReverifier = entrees.some((e) => e && e.resolution.statut !== 'a_jour');
        const inconnue = entrees.some((e) => !e) && etat.erreur !== null;
        if (aReverifier) {
          decorations.push(Decoration.inline(plage.from, plage.to, { class: 'fl-source-rev' }));
        }
        let texte = '';
        if (aReverifier) texte = etiquettes.rev || '';
        else if (inconnue) texte = etiquettes.inconnue || '';
        else if (plage.refs.length > 1 && typeof etiquettes.sources === 'function') texte = etiquettes.sources(plage.refs.length);
        if (texte) {
          decorations.push(Decoration.widget(plage.to, () => etiquetteDom(texte), { side: 1, key: `source-${plage.to}-${texte}`, ignoreSelection: true }));
        }
      }
      return DecorationSet.create(doc, decorations);
    };

    const redessiner = (view) => {
      if (vueCourante !== view || view.isDestroyed) return;
      view.dispatch(view.state.tr.setMeta(cleResolutionLiens, true).setMeta('addToHistory', false));
    };

    const resoudreVue = async (view) => {
      if (vueCourante !== view || view.isDestroyed) return;
      const maintenant = Date.now();
      if (maintenant < prochainEssai) {
        planifier(view, prochainEssai - maintenant);
        return;
      }
      const inconnues = new Map();
      const plages = plagesSource(view.state.doc);
      if (plages.length) ouverte = true;
      for (const plage of plages) {
        for (const ref of plage.refs) {
          const cle = cleRef(ref);
          const entree = cache.get(cle);
          if ((entree && maintenant - entree.at < options.ttlMs) || enCours.has(cle) || inconnues.has(cle)) continue;
          inconnues.set(cle, { t: ref.t, id: ref.id, v: ref.v });
        }
      }
      if (!inconnues.size) return;
      const items = [...inconnues.values()];
      const lots = [];
      for (let i = 0; i < items.length; i += LOT_LIENS_MAX) lots.push(items.slice(i, i + LOT_LIENS_MAX));
      for (const item of items) enCours.add(cleRef(item));
      publier({ chargement: true });
      let erreurLot = null;
      const recues = new Set();
      await Promise.all(lots.map(async (lot) => {
        try {
          const reponse = await options.resoudre(lot);
          const verifieLe = reponse && typeof reponse.verifie_le === 'string' ? reponse.verifie_le : null;
          const liste = reponse && Array.isArray(reponse.resolutions) ? reponse.resolutions : [];
          for (const r of liste) {
            if (!r || typeof r.t !== 'string' || typeof r.id !== 'string' || typeof r.v !== 'string' || !STATUTS.includes(r.statut)) continue;
            const demandees = lot.filter((x) => x.t === r.t && x.id === r.id && x.v === r.v);
            if (demandees.length !== 1) continue;
            cache.set(cleRef(demandees[0]), { resolution: normaliser(r), verifieLe, at: Date.now() });
            recues.add(cleRef(demandees[0]));
          }
        } catch (erreur) {
          erreurLot = erreur;
        } finally {
          for (const item of lot) enCours.delete(cleRef(item));
        }
      }));
      if (vueCourante !== view || view.isDestroyed) return;
      if (!erreurLot && items.some((i) => !recues.has(cleRef(i)))) erreurLot = { incomplete: true };
      if (erreurLot) {
        const limite = Boolean(erreurLot.response && erreurLot.response.status === 429);
        publier({ chargement: false, erreur: limite ? 'limite' : (erreurLot.incomplete ? 'incomplete' : 'indisponible') });
        if (limite) {
          const delai = attente(erreurLot);
          prochainEssai = Date.now() + delai;
          if (relances429 < 1) {
            relances429 += 1;
            planifier(view, delai);
          }
        } else {
          echecs += 1;
          const delai = Math.min(BACKOFF_BASE_MS * 2 ** (echecs - 1), BACKOFF_MAX_MS);
          prochainEssai = Date.now() + delai;
          planifier(view, delai);
        }
      } else {
        relances429 = 0;
        echecs = 0;
        prochainEssai = 0;
        publier({ chargement: false, erreur: null });
      }
      redessiner(view);
    };

    const planifier = (view, delai) => {
      clearTimeout(minuteur);
      minuteur = setTimeout(() => { resoudreVue(view); }, delai);
    };

    return [
      new Plugin({
        key: cleResolutionLiens,
        state: {
          init: (_, state) => construire(state.doc),
          apply: (tr, ancien) => (tr.docChanged || tr.getMeta(cleResolutionLiens) ? construire(tr.doc) : ancien),
        },
        view: (vue) => {
          vueCourante = vue;
          planifier(vue, 0);
          return {
            update: (view, precedent) => {
              if (view.state.doc !== precedent.doc) planifier(view, ouverte ? options.delaiMs : 0);
            },
            destroy: () => {
              if (vueCourante === vue) {
                vueCourante = null;
                clearTimeout(minuteur);
              }
            },
          };
        },
        props: {
          decorations(state) {
            return cleResolutionLiens.getState(state);
          },
          handleClick(view, pos, evenement) {
            const cible = evenement && evenement.target;
            if (!cible || !cible.closest || !cible.closest('.fl-source')) return false;
            const plage = liensSur(view.state, pos);
            if (!plage) return false;
            options.onClic({
              pos,
              from: plage.from,
              to: plage.to,
              refs: plage.refs,
              rect: rectDe(view, plage.from, plage.to),
              caseId: options.caseId(),
            });
            return true;
          },
        },
      }),
    ];
  },
});

export default ResolutionLiens;
