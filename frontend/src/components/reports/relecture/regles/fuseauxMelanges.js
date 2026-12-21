import { CLE_MESSAGE } from '../outils';
import { trouverHorodatages } from '../horodatages';

const ID = 'fuseaux_melanges';

function reference(occurrences) {
  const effectifs = new Map();
  occurrences.forEach((o) => effectifs.set(o.fuseau, (effectifs.get(o.fuseau) || 0) + 1));
  const maximum = Math.max(...effectifs.values());
  const ex = [...effectifs.keys()].filter((f) => effectifs.get(f) === maximum);
  return ex.includes('UTC') ? 'UTC' : ex[0];
}

export const fuseauxMelanges = {
  id: ID,
  langues: ['fr', 'en'],
  portee: 'rapport',
  verifierRapport(contextes) {
    const occurrences = [];
    contextes.forEach((contexte) => {
      contexte.phrases.forEach((phrase) => {
        trouverHorodatages(phrase.texte).forEach((h) => {
          if (h.fuseau !== null) occurrences.push({ section: contexte.section, debut: phrase.debut + h.debut, fin: phrase.debut + h.fin, fuseau: h.fuseau });
        });
      });
    });
    if (new Set(occurrences.map((o) => o.fuseau)).size < 2) return [];
    const majoritaire = reference(occurrences);
    return occurrences
      .filter((o) => o.fuseau !== majoritaire)
      .map((o) => ({
        section: o.section,
        debut: o.debut,
        fin: o.fin,
        message: { cle: CLE_MESSAGE(ID), params: { fuseau: o.fuseau, majoritaire } },
      }));
  },
};
