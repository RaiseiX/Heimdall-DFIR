import { CERTITUDE, ATTENUATION, MARQUEURS_HYPOTHESE, HYPOTHESE_TRANCHEE, NEGATION_AVANT_FR, NEGATION_APRES_FR } from '../lexiques';
import { CLE_MESSAGE, compiler, correspondances } from '../outils';

const ID = 'incertitude_comme_fait';
const LANGUES = ['fr', 'en'];

const motifs = {};
LANGUES.forEach((langue) => {
  motifs[langue] = {
    certitude: compiler(CERTITUDE[langue]),
    attenuation: compiler(ATTENUATION[langue]),
    hypothese: compiler(MARQUEURS_HYPOTHESE[langue]),
    tranchee: compiler(HYPOTHESE_TRANCHEE[langue]),
  };
});

const present = (re, texte) => correspondances(re, texte).length > 0;

const dansPassageIncertain = (paragraphes, phrase) => paragraphes.some((p) => (
  phrase.debut >= p.debut && phrase.debut < p.fin
  && (p.nature === 'hypothese' || (p.nature === 'interpretation' && p.confiance === 'faible'))
));

const dansConstat = (paragraphes, phrase) => paragraphes.some((p) => p.nature === 'constat' && phrase.debut >= p.debut && phrase.debut < p.fin);

function niee(langue, texte, m) {
  if (langue !== 'fr') return false;
  const avant = texte.slice(0, m.index);
  const apres = texte.slice(m.index + m[0].length);
  return NEGATION_AVANT_FR.test(avant) && NEGATION_APRES_FR.test(apres);
}

export const incertitudeCommeFait = {
  id: ID,
  langues: LANGUES,
  verifier(contexte) {
    const re = motifs[contexte.langue];
    if (!re) return [];
    const paragraphes = contexte.paragraphes || [];
    const resultat = [];
    contexte.phrases.forEach((phrase) => {
      const marquee = dansPassageIncertain(paragraphes, phrase);
      const explicite = !marquee
        && !dansConstat(paragraphes, phrase)
        && present(re.hypothese, phrase.texte)
        && !present(re.tranchee, phrase.texte);
      if (!marquee && !explicite) return;
      if (present(re.attenuation, phrase.texte)) return;
      correspondances(re.certitude, phrase.texte).forEach((m) => {
        if (niee(contexte.langue, phrase.texte, m)) return;
        resultat.push({
          debut: phrase.debut + m.index,
          fin: phrase.debut + m.index + m[0].length,
          message: { cle: CLE_MESSAGE(ID), params: { expression: m[0] } },
        });
      });
    });
    return resultat;
  },
};
