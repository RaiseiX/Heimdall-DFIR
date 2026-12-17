import { DATE_VAGUE, DATE_ABSOLUE } from '../lexiques';
import { regleParExpressions, phraseContenant } from '../outils';

const base = regleParExpressions('date_vague', ['fr', 'en'], DATE_VAGUE);

export const dateVague = {
  ...base,
  verifier(contexte) {
    return base.verifier(contexte).filter((r) => {
      const phrase = phraseContenant(contexte, r.debut);
      return !(phrase && DATE_ABSOLUE.test(phrase.texte));
    });
  },
};
