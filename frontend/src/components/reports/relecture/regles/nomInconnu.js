import { CLE_MESSAGE } from '../outils';
import { candidatsDeContexte, cleTerme } from './candidatsTermes';

const ID = 'nom_inconnu';

export const nomInconnu = {
  id: ID,
  langues: ['fr', 'en'],
  verifier(contexte, donnees) {
    const termes = donnees && donnees.termes;
    if (!termes) return [];
    const remarques = [];
    candidatsDeContexte(contexte).forEach((c) => {
      const reponse = termes[cleTerme(c.type, c.valeur)];
      if (!reponse || reponse.present !== false || reponse.partiel || reponse.indisponible) return;
      const brute = { debut: c.debut, fin: c.fin, message: { cle: CLE_MESSAGE(ID), params: { valeur: c.valeur } } };
      if (typeof reponse.suggestion === 'string' && reponse.suggestion) brute.suggestion = reponse.suggestion;
      remarques.push(brute);
    });
    return remarques;
  },
};
