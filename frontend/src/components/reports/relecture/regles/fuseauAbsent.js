import { CLE_MESSAGE } from '../outils';
import { trouverHorodatages } from '../horodatages';

const ID = 'fuseau_absent';
const MOT_FUSEAU = /(?<![\p{L}\p{N}_])(?:UTC|GMT|CEST|CET)(?![\p{L}\p{N}_])/u;

export const fuseauAbsent = {
  id: ID,
  langues: ['fr', 'en'],
  portee: 'rapport',
  verifierRapport(contextes) {
    const parPhrase = [];
    let utcAilleurs = false;
    contextes.forEach((contexte) => {
      contexte.phrases.forEach((phrase) => {
        const horodatages = trouverHorodatages(phrase.texte);
        if (horodatages.some((h) => h.fuseau === 'UTC')) utcAilleurs = true;
        parPhrase.push({ contexte, phrase, horodatages });
      });
    });
    const resultat = [];
    parPhrase.forEach(({ contexte, phrase, horodatages }) => {
      if (horodatages.length === 0) return;
      if (horodatages.some((h) => h.fuseau !== null) || MOT_FUSEAU.test(phrase.texte)) return;
      horodatages.forEach((h) => {
        resultat.push({
          section: contexte.section,
          debut: phrase.debut + h.debut,
          fin: phrase.debut + h.fin,
          message: { cle: utcAilleurs ? `${CLE_MESSAGE(ID)}_utc` : CLE_MESSAGE(ID), params: { heure: h.texte } },
        });
      });
    });
    return resultat;
  },
};
