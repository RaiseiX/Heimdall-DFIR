import { CLE_MESSAGE } from '../outils';

export const SECTION_SYNTHESE = 'executive_summary';
export const MOTS_SYNTHESE_MAX = 150;

export const syntheseLongue = {
  id: 'synthese_longue',
  langues: ['fr', 'en'],
  verifier(contexte) {
    if (contexte.section !== SECTION_SYNTHESE) return [];
    const mots = [...contexte.texte.matchAll(/\S+/g)].filter((m) => /[\p{L}\p{N}]/u.test(m[0]));
    if (mots.length <= MOTS_SYNTHESE_MAX) return [];
    const debut = mots[MOTS_SYNTHESE_MAX].index;
    return [{
      debut,
      fin: contexte.texte.length,
      passage: contexte.texte,
      message: { cle: CLE_MESSAGE('synthese_longue'), params: { mots: mots.length, max: MOTS_SYNTHESE_MAX } },
    }];
  },
};
