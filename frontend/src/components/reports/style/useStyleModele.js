import { useCallback, useEffect, useState } from 'react';
import { reportsAPI } from '../../../utils/api';
import { chargerPolices, variablesCss } from './styleModele';

const INITIAL = { statut: 'integre', variables: null, modele: null, confiance: null };

const confianceSure = (n) => (n && n.confiance && typeof n.confiance === 'object' ? n.confiance : null);

const lirePolice = async (fichier, empreinte) => (await reportsAPI.police(fichier, empreinte)).data;

const modeleSur = (m) => (m && typeof m.nom === 'string' && Number.isInteger(m.numero)
  ? { id: m.id, nom: m.nom, numero: m.numero, source: m.source }
  : null);

export default function useStyleModele(caseId) {
  const [etat, setEtat] = useState(() => (caseId ? { ...INITIAL, statut: 'chargement' } : INITIAL));
  const [essai, setEssai] = useState(0);

  useEffect(() => {
    if (!caseId) {
      setEtat(INITIAL);
      return undefined;
    }
    let actif = true;
    setEtat({ ...INITIAL, statut: 'chargement' });
    Promise.resolve().then(() => reportsAPI.styleAffaire(caseId)).then(async ({ data }) => {
      if (!actif) return;
      const variables = variablesCss(data);
      const modele = modeleSur(data && data.modele);
      const confiance = confianceSure(data && data.neutralisation);
      if (!variables) {
        setEtat({ statut: 'integre', variables: null, modele, confiance });
        return;
      }
      setEtat({ statut: 'polices', variables, modele, confiance });
      const resultat = await chargerPolices(data.polices, { lire: lirePolice });
      if (actif) setEtat({ statut: resultat === 'pret' ? 'pret' : 'polices_indisponibles', variables, modele, confiance });
    }).catch(() => {
      if (actif) setEtat({ statut: 'erreur', variables: null, modele: null, confiance: null });
    });
    return () => { actif = false; };
  }, [caseId, essai]);

  const recharger = useCallback(() => setEssai((n) => n + 1), []);

  return { ...etat, recharger };
}
