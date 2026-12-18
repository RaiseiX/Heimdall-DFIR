import { useCallback, useEffect, useRef, useState } from 'react';
import { reportsAPI } from '../../../utils/api';
import { TYPES_IOC, mentionValide } from '../collab/mentionRapport';

export const TYPES_FILTRE = {
  tous: undefined,
  hote: ['hote'],
  compte: ['compte'],
  ioc: TYPES_IOC,
  preuve: ['preuve'],
  fichiers: ['chemin'],
};

export const FILTRES = ['tous', 'hote', 'compte', 'ioc', 'preuve', 'fichiers'];

const DELAI_MS = 200;
const LIMITE = 8;
const MIN_CARACTERES = 2;
const MIN_CARACTERES_FICHIERS = 3;
const minimum = (filtre) => (filtre === 'fichiers' ? MIN_CARACTERES_FICHIERS : MIN_CARACTERES);
const ATTENTE_DEFAUT_MS = 1000;
const ATTENTE_MAX_MS = 5000;

const REPOS = { statut: 'repos', items: [], curseur: null, partiel: [], indisponible: [] };

const monoType = (filtre) => Array.isArray(TYPES_FILTRE[filtre]) && TYPES_FILTRE[filtre].length === 1;

function lireReponse(data) {
  const brut = data && Array.isArray(data.resultats) ? data.resultats : [];
  return {
    items: brut.filter((r) => mentionValide(r)),
    curseur: data && typeof data.curseur_suivant === 'string' && data.curseur_suivant ? data.curseur_suivant : null,
    partiel: data && Array.isArray(data.partiel) ? data.partiel : [],
    indisponible: data && Array.isArray(data.indisponible) ? data.indisponible : [],
  };
}

function attente(erreur) {
  const h = erreur && erreur.response && erreur.response.headers;
  const brut = h ? (h['retry-after'] ?? (typeof h.get === 'function' ? h.get('retry-after') : undefined)) : undefined;
  const secondes = Number(brut);
  if (!Number.isFinite(secondes) || secondes <= 0) return ATTENTE_DEFAUT_MS;
  return Math.min(secondes * 1000, ATTENTE_MAX_MS);
}

export function useRechercheMentions({ caseId, requete, filtre = 'tous', actif = true }) {
  const [etat, setEtat] = useState(REPOS);
  const controleur = useRef(null);
  const chargeSuite = useRef(false);
  const courant = useRef({ caseId, q: '', filtre });
  const q = typeof requete === 'string' ? requete.trim() : '';
  courant.current = { caseId, q, filtre };

  useEffect(() => {
    if (!actif || !caseId || q.length < minimum(filtre)) {
      setEtat((precedent) => (precedent.statut === 'repos' ? precedent : REPOS));
      return undefined;
    }
    const ctrl = new AbortController();
    controleur.current = ctrl;
    chargeSuite.current = false;
    let minuteur = null;
    setEtat({ ...REPOS, statut: 'chargement' });

    const lancer = (tentative, delai) => {
      minuteur = setTimeout(async () => {
        try {
          const { data } = await reportsAPI.rechercherMentions(caseId, { q, types: TYPES_FILTRE[filtre], limite: LIMITE, signal: ctrl.signal });
          if (ctrl.signal.aborted) return;
          const lu = lireReponse(data);
          setEtat({ ...lu, statut: lu.items.length ? 'ok' : (lu.indisponible.length ? 'indisponible' : 'vide') });
        } catch (erreur) {
          if (ctrl.signal.aborted) return;
          if (erreur && erreur.response && erreur.response.status === 429) {
            setEtat({ ...REPOS, statut: 'limite' });
            if (tentative === 0) lancer(1, attente(erreur));
            return;
          }
          setEtat({ ...REPOS, statut: 'erreur' });
        }
      }, delai);
    };
    lancer(0, DELAI_MS);

    return () => {
      ctrl.abort();
      clearTimeout(minuteur);
    };
  }, [caseId, q, filtre, actif]);

  const suite = useCallback(async () => {
    const { caseId: dossier, q: recherche, filtre: f } = courant.current;
    const ctrl = controleur.current;
    if (chargeSuite.current || !ctrl || ctrl.signal.aborted || !monoType(f)) return;
    const curseur = etatRef.current.curseur;
    if (!curseur) return;
    chargeSuite.current = true;
    try {
      const { data } = await reportsAPI.rechercherMentions(dossier, { q: recherche, types: TYPES_FILTRE[f], limite: LIMITE, curseur, signal: ctrl.signal });
      if (ctrl.signal.aborted) return;
      const lu = lireReponse(data);
      setEtat((precedent) => ({ ...lu, statut: 'ok', items: [...precedent.items, ...lu.items] }));
    } catch (erreur) {
      if (ctrl.signal.aborted) return;
      const limite = erreur && erreur.response && erreur.response.status === 429;
      setEtat((precedent) => ({ ...precedent, statut: limite ? 'limite' : 'erreur' }));
    } finally {
      chargeSuite.current = false;
    }
  }, []);

  const etatRef = useRef(etat);
  etatRef.current = etat;

  return {
    statut: etat.statut,
    items: etat.items,
    partiel: etat.partiel,
    indisponible: etat.indisponible,
    peutSuite: Boolean(etat.curseur) && monoType(filtre) && etat.statut === 'ok',
    suite,
  };
}

export default useRechercheMentions;
