import { useCallback, useEffect, useState } from 'react';
import { reportsAPI } from '../../../utils/api';
import { blocksOfTemplate, planDuModele } from './planModele';

const NO_BLOCKS = [];
const AUCUN = { statut: 'aucun', plan: null, blocks: NO_BLOCKS };

export default function useSectionsModele(caseId, modele, clesReliees) {
  const [etat, setEtat] = useState(AUCUN);
  const [essai, setEssai] = useState(0);
  const identifiant = modele ? `${modele.id}:${modele.numero}` : null;

  useEffect(() => {
    if (!caseId || !identifiant) {
      setEtat(AUCUN);
      return undefined;
    }
    let actif = true;
    setEtat({ statut: 'chargement', plan: null, blocks: NO_BLOCKS });
    Promise.resolve().then(() => reportsAPI.modeleResolu(caseId)).then(({ data }) => {
      if (actif) setEtat({ statut: 'pret', plan: planDuModele(data && data.contenu, clesReliees), blocks: blocksOfTemplate(data && data.contenu) });
    }).catch(() => {
      if (actif) setEtat({ statut: 'erreur', plan: null, blocks: NO_BLOCKS });
    });
    return () => { actif = false; };
  }, [caseId, identifiant, essai, clesReliees]);

  const recharger = useCallback(() => setEssai((n) => n + 1), []);
  return { ...etat, recharger };
}
