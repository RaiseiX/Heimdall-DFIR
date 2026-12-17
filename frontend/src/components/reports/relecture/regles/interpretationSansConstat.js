import { CLE_MESSAGE } from '../outils';

export const EXTRAIT_MAX = 80;

export const interpretationSansConstat = {
  id: 'interpretation_sans_constat',
  langues: ['fr', 'en'],
  verifier(contexte) {
    const paragraphes = contexte.paragraphes || [];
    if (paragraphes.some((p) => p.nature === 'constat')) return [];
    return paragraphes
      .filter((p) => p.nature === 'interpretation' && contexte.texte.slice(p.debut, p.fin).trim())
      .map((p) => ({
        debut: p.debut,
        fin: Math.min(p.fin, p.debut + EXTRAIT_MAX),
        passage: contexte.texte.slice(p.debut, p.fin),
        message: { cle: CLE_MESSAGE('interpretation_sans_constat'), params: {} },
      }));
  },
};
