import { useEffect, useRef, useState } from 'react';
import { cleTerme } from './regles/candidatsTermes';

export const DELAI_TERMES_MS = 800;
export const TTL_TERMES_MS = 5 * 60 * 1000;
export const ATTENTE_ERREUR_MS = 30 * 1000;
export const TERMES_MAX = 100;
export const FICHIERS_MAX = 20;

const resume = (r) => {
  const sortie = { present: r.present === true };
  if (typeof r.suggestion === 'string' && r.suggestion) sortie.suggestion = r.suggestion;
  if (r.partiel === true) sortie.partiel = true;
  if (r.indisponible === true) sortie.indisponible = true;
  return sortie;
};

export function creerCoherenceTermes({
  caseId, verifier, surChangement = () => {}, delaiMs = DELAI_TERMES_MS, ttlMs = TTL_TERMES_MS, maintenant = Date.now,
}) {
  const cache = new Map();
  let souhaites = [];
  let minuteur = null;
  let controleur = null;
  let detruit = false;
  let relancer = false;
  let pauseJusqua = 0;
  let etat = { chargement: false, erreur: null };

  const publier = (partiel) => {
    etat = { ...etat, ...partiel };
    surChangement(etat);
  };

  const manquants = () => {
    if (maintenant() < pauseJusqua) return [];
    const liste = [];
    let fichiers = 0;
    souhaites.forEach((t) => {
      if (liste.length >= TERMES_MAX) return;
      const entree = cache.get(cleTerme(t.type, t.valeur));
      if (entree && maintenant() - entree.at < ttlMs) return;
      if (t.type === 'fichier') {
        if (fichiers >= FICHIERS_MAX) return;
        fichiers += 1;
      }
      liste.push({ type: t.type, valeur: t.valeur });
    });
    return liste;
  };

  const planifier = () => {
    clearTimeout(minuteur);
    minuteur = setTimeout(envoyer, delaiMs);
  };

  async function envoyer() {
    minuteur = null;
    if (detruit) return;
    if (controleur) {
      relancer = true;
      return;
    }
    const termes = manquants();
    if (termes.length === 0) return;
    const local = new AbortController();
    controleur = local;
    publier({ chargement: true });
    try {
      const brut = await verifier(caseId, termes, { signal: local.signal });
      if (detruit || local.signal.aborted) return;
      const donnees = brut && brut.data ? brut.data : brut;
      const resultats = donnees && Array.isArray(donnees.resultats) ? donnees.resultats : [];
      const parCle = new Map(resultats.filter((r) => r && typeof r.type === 'string' && typeof r.valeur === 'string').map((r) => [cleTerme(r.type, r.valeur), r]));
      const at = maintenant();
      termes.forEach((t) => {
        const r = parCle.get(cleTerme(t.type, t.valeur));
        cache.set(cleTerme(t.type, t.valeur), { at, resume: r ? resume(r) : { present: false, partiel: true } });
      });
      publier({ chargement: false, erreur: null });
    } catch (erreur) {
      if (detruit || local.signal.aborted) return;
      pauseJusqua = maintenant() + ATTENTE_ERREUR_MS;
      publier({ chargement: false, erreur: erreur && erreur.response && erreur.response.status === 429 ? 'limite' : 'indisponible' });
    } finally {
      if (controleur === local) controleur = null;
      if (relancer && !detruit) {
        relancer = false;
        planifier();
      }
    }
  }

  return {
    demander(termes) {
      if (detruit || !caseId || typeof verifier !== 'function') return;
      souhaites = Array.isArray(termes) ? termes : [];
      if (manquants().length > 0) planifier();
    },
    lire() {
      const sortie = {};
      cache.forEach((entree, cle) => { sortie[cle] = entree.resume; });
      return sortie;
    },
    etat: () => etat,
    detruire() {
      detruit = true;
      clearTimeout(minuteur);
      if (controleur) controleur.abort();
    },
  };
}

export default function useCoherenceTermes({ caseId, verifier, actif }) {
  const [version, setVersion] = useState(0);
  const controleur = useRef(null);
  const verifierRef = useRef(verifier);
  verifierRef.current = verifier;
  const disponible = typeof verifier === 'function';
  useEffect(() => {
    if (!actif || !caseId || !disponible) {
      controleur.current = null;
      return undefined;
    }
    const c = creerCoherenceTermes({
      caseId,
      verifier: (...args) => verifierRef.current(...args),
      surChangement: () => setVersion((v) => v + 1),
    });
    controleur.current = c;
    return () => {
      c.detruire();
      if (controleur.current === c) controleur.current = null;
    };
  }, [actif, caseId, disponible]);
  return { version, controleur };
}
