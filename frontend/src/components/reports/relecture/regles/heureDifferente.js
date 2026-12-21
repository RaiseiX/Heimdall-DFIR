import { CLE_MESSAGE, phraseContenant } from '../outils';
import { trouverHorodatages } from '../horodatages';
import { cleRef, horodatageUtc } from '../../collab/lienSource';

const ID = 'heure_differente';

function instantsEvenements(plage, resolutions) {
  const instants = [];
  plage.refs.forEach((ref) => {
    if (ref.t !== 'evenement') return;
    const resolution = resolutions[cleRef(ref)];
    const ts = resolution && resolution.actuel && resolution.actuel.ts;
    if (typeof ts !== 'string' || !horodatageUtc(ts)) return;
    instants.push({ ms: new Date(ts).getTime(), ts });
  });
  return instants;
}

function concorde(h, ms) {
  const pas = h.precision === 'seconde' ? 1000 : 60000;
  if (h.instant !== undefined) return Math.floor(h.instant / pas) === Math.floor(ms / pas);
  const minuteJour = (((h.h * 60 + h.mi - (h.decalageMin || 0)) % 1440) + 1440) % 1440;
  const d = new Date(ms);
  if (minuteJour !== d.getUTCHours() * 60 + d.getUTCMinutes()) return false;
  return h.precision !== 'seconde' || h.s === d.getUTCSeconds();
}

function heuresDans(contexte, debut, fin) {
  return trouverHorodatages(contexte.texte.slice(debut, fin)).map((h) => ({ ...h, debut: debut + h.debut, fin: debut + h.fin }));
}

export const heureDifferente = {
  id: ID,
  langues: ['fr', 'en'],
  verifier(contexte, donnees) {
    const resolutions = donnees && donnees.resolutions;
    if (!resolutions || !contexte.liens || contexte.liens.length === 0) return [];
    const remarques = [];
    contexte.liens.forEach((plage) => {
      const instants = instantsEvenements(plage, resolutions);
      if (instants.length === 0) return;
      let heures = heuresDans(contexte, plage.debut, plage.fin);
      if (heures.length === 0) {
        const avant = phraseContenant(contexte, plage.debut);
        const apres = phraseContenant(contexte, plage.fin - 1);
        const debut = Math.min(plage.debut, avant ? avant.debut : plage.debut);
        const fin = Math.max(plage.fin, apres ? apres.fin : plage.fin);
        heures = heuresDans(contexte, debut, fin);
      }
      if (heures.length === 0) return;
      if (heures.some((h) => instants.some((i) => concorde(h, i.ms)))) return;
      const premiere = heures[0];
      remarques.push({
        debut: premiere.debut,
        fin: premiere.fin,
        message: { cle: CLE_MESSAGE(ID), params: { texte: premiere.texte, evenement: horodatageUtc(instants[0].ts) } },
      });
    });
    return remarques;
  },
};
