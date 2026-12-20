import { useEffect, useMemo, useState } from 'react';
import { settingsAPI } from '../../../utils/api';
import { currentUser } from '../../../utils/auth';
import { normaliserConfiance } from '../../../lib/neutralisation';

const VIDE = Object.freeze({ domaines: [], plages: [] });
const DUREE_CACHE_MS = 60000;

let cache = null;

const idUtilisateur = () => {
  const u = currentUser();
  return u && u.id !== undefined && u.id !== null ? String(u.id) : '';
};

export function reinitialiserConfiance() {
  cache = null;
}

function valide(brut) {
  const n = normaliserConfiance(brut);
  return n && !n.erreurs ? n : VIDE;
}

function charger() {
  const maintenant = Date.now();
  const utilisateur = idUtilisateur();
  if (utilisateur && cache && cache.utilisateur === utilisateur && maintenant - cache.depuis < DUREE_CACHE_MS) return cache.promesse;
  const promesse = Promise.resolve()
    .then(() => settingsAPI.getReportNeutralisation())
    .then((reponse) => valide(reponse && reponse.data && reponse.data.confiance))
    .catch(() => {
      if (cache && cache.promesse === promesse) cache = null;
      return VIDE;
    });
  cache = utilisateur ? { promesse, depuis: maintenant, utilisateur } : null;
  return promesse;
}

export function fusionnerConfiance(...listes) {
  const domaines = [];
  const plages = [];
  listes.forEach((brut) => {
    const n = valide(brut);
    domaines.push(...n.domaines);
    plages.push(...n.plages);
  });
  return valide({ domaines, plages });
}

export function useConfianceNeutralisation({ modele = null } = {}) {
  const [plateforme, setPlateforme] = useState(VIDE);
  const cleModele = JSON.stringify(modele || null);

  useEffect(() => {
    let actif = true;
    charger().then((n) => { if (actif) setPlateforme(n); });
    return () => { actif = false; };
  }, []);

  return useMemo(() => fusionnerConfiance(plateforme, JSON.parse(cleModele)), [plateforme, cleModele]);
}

export default useConfianceNeutralisation;
