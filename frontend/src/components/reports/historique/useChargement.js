import { useEffect, useRef, useState } from 'react';
import { statutErreur, cleErreurServeur } from './formats';

export function useChargement(charger, cles) {
  const [etat, setEtat] = useState({ statut: 'chargement', donnees: null, code: null, cle: null });
  const [essai, setEssai] = useState(0);
  const chargerRef = useRef(charger);
  chargerRef.current = charger;
  useEffect(() => {
    let annule = false;
    const promesse = chargerRef.current();
    if (!promesse) {
      setEtat({ statut: 'vide', donnees: null, code: null });
      return undefined;
    }
    setEtat({ statut: 'chargement', donnees: null, code: null });
    promesse
      .then((donnees) => { if (!annule) setEtat({ statut: 'ok', donnees, code: null }); })
      .catch((err) => { if (!annule) setEtat({ statut: 'erreur', donnees: null, code: statutErreur(err), cle: cleErreurServeur(err) }); });
    return () => { annule = true; };
  }, [...cles, essai]);
  return { ...etat, recharger: () => setEssai((n) => n + 1) };
}
