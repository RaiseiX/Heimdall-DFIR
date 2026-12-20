import { Extension } from '@tiptap/core';
import { Plugin, PluginKey, NodeSelection } from '@tiptap/pm/state';
import { Decoration, DecorationSet } from '@tiptap/pm/view';
import { mentionValide } from '../collab/mentionRapport';
import { neutraliserValeur } from '../../../lib/neutralisation';

export const cleResolution = new PluginKey('resolutionMentions');

const LOT_MAX = 200;
const DELAI_MS = 800;
const TTL_MS = 5 * 60 * 1000;
const ATTENTE_TTL_MS = 25 * 1000;
const ATTENTE_RELANCE_MS = 30 * 1000;
const ATTENTE_RELANCES_MAX = 40;
const STATUTS = ['resolue', 'modifiee', 'supprimee', 'introuvable', 'hors_dossier', 'en_attente'];

export function formePdf(type, valeur) {
  return neutraliserValeur(type, valeur);
}

export const clePourMention = (type, id) => `${type}:${id}`;

function mentionsDe(doc) {
  const liste = [];
  doc.descendants((noeud, pos) => {
    if (noeud.type.name === 'mention') liste.push({ noeud, pos });
    return !noeud.isLeaf;
  });
  return liste;
}

export const ResolutionMentions = Extension.create({
  name: 'resolutionMentions',

  addOptions() {
    return {
      caseId: () => null,
      resoudre: async () => ({ resolutions: [] }),
      etiquettes: () => ({}),
      onClic: () => {},
      delaiMs: DELAI_MS,
      ttlMs: TTL_MS,
    };
  },

  addProseMirrorPlugins() {
    const options = this.options;
    const cache = new Map();
    const enCours = new Set();
    let minuteur = null;
    let vueCourante = null;
    let ouverte = false;
    let relances = 0;

    const construire = (doc) => {
      const etiquettes = options.etiquettes() || {};
      const decorations = [];
      for (const { noeud, pos } of mentionsDe(doc)) {
        const entree = cache.get(clePourMention(noeud.attrs.type, noeud.attrs.id));
        if (!entree) continue;
        const statut = entree.resolution.statut;
        if (!STATUTS.includes(statut)) continue;
        const etiquette = etiquettes[statut] || '';
        const attrs = { 'data-statut': statut };
        if (etiquette) attrs['data-etiquette'] = etiquette;
        decorations.push(Decoration.node(pos, pos + noeud.nodeSize, attrs, { statut, etiquette }));
      }
      return DecorationSet.create(doc, decorations);
    };

    const armerRelance = (view) => {
      const enAttente = mentionsDe(view.state.doc).some(({ noeud }) => {
        const entree = cache.get(clePourMention(noeud.attrs.type, noeud.attrs.id));
        return entree && entree.resolution.statut === 'en_attente';
      });
      if (!enAttente) {
        relances = 0;
        return;
      }
      if (relances >= ATTENTE_RELANCES_MAX) return;
      relances += 1;
      planifier(view, ATTENTE_RELANCE_MS);
    };

    const resoudreVue = async (view) => {
      if (vueCourante !== view || view.isDestroyed) return;
      const maintenant = Date.now();
      const inconnues = new Map();
      const presentes = mentionsDe(view.state.doc);
      if (presentes.length) ouverte = true;
      for (const { noeud } of presentes) {
        if (!mentionValide(noeud.attrs)) continue;
        const { type, id, libelle, empreinte } = noeud.attrs;
        const cle = clePourMention(type, id);
        const entree = cache.get(cle);
        const duree = entree && entree.resolution.statut === 'en_attente' ? Math.min(ATTENTE_TTL_MS, options.ttlMs) : options.ttlMs;
        if ((entree && maintenant - entree.at < duree) || enCours.has(cle) || inconnues.has(cle)) continue;
        const item = { type, id, libelle };
        if (empreinte) item.empreinte = empreinte;
        inconnues.set(cle, item);
      }
      if (!inconnues.size) {
        armerRelance(view);
        return;
      }
      const items = [...inconnues.values()];
      const lots = [];
      for (let i = 0; i < items.length; i += LOT_MAX) lots.push(items.slice(i, i + LOT_MAX));
      for (const lot of lots) for (const item of lot) enCours.add(clePourMention(item.type, item.id));
      await Promise.all(lots.map(async (lot) => {
        try {
          const reponse = await options.resoudre(lot);
          const verifieLe = reponse && reponse.verifie_le ? reponse.verifie_le : null;
          const liste = reponse && Array.isArray(reponse.resolutions) ? reponse.resolutions : [];
          for (const r of liste) {
            if (r && typeof r.type === 'string' && typeof r.id === 'string') {
              cache.set(clePourMention(r.type, r.id), { resolution: r, verifieLe: typeof r.verifie_le === 'string' && r.verifie_le ? r.verifie_le : verifieLe, at: Date.now() });
            }
          }
        } catch {
        } finally {
          for (const item of lot) enCours.delete(clePourMention(item.type, item.id));
        }
      }));
      if (vueCourante !== view || view.isDestroyed) return;
      view.dispatch(view.state.tr.setMeta(cleResolution, true).setMeta('addToHistory', false));
      armerRelance(view);
    };

    const planifier = (view, delai) => {
      clearTimeout(minuteur);
      minuteur = setTimeout(() => { resoudreVue(view); }, delai);
    };

    const signaler = (view, pos, noeud, evenement) => {
      const entree = cache.get(clePourMention(noeud.attrs.type, noeud.attrs.id)) || null;
      const dom = view.nodeDOM(pos);
      options.onClic({
        attrs: { ...noeud.attrs },
        pos,
        resolution: entree ? entree.resolution : null,
        verifieLe: entree ? entree.verifieLe : null,
        rect: dom && dom.getBoundingClientRect ? dom.getBoundingClientRect() : null,
        ouvrirLien: Boolean(evenement && (evenement.ctrlKey || evenement.metaKey)),
        caseId: options.caseId(),
      });
    };

    return [
      new Plugin({
        key: cleResolution,
        state: {
          init: (_, state) => construire(state.doc),
          apply: (tr, ancien) => (tr.docChanged || tr.getMeta(cleResolution) ? construire(tr.doc) : ancien),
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
            return cleResolution.getState(state);
          },
          handleClickOn(view, pos, noeud, posNoeud, evenement) {
            if (noeud.type.name !== 'mention') return false;
            signaler(view, posNoeud, noeud, evenement);
            return true;
          },
          handleKeyDown(view, evenement) {
            const sel = view.state.selection;
            if (evenement.key !== 'Enter' || !(sel instanceof NodeSelection) || sel.node.type.name !== 'mention') return false;
            signaler(view, sel.from, sel.node, evenement);
            return true;
          },
        },
      }),
    ];
  },
});

export default ResolutionMentions;
