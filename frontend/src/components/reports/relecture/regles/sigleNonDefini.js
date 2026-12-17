import { SIGLES_CONNUS } from '../lexiques';
import { CLE_MESSAGE } from '../outils';

const LETTRE_OU_LIEN = '\\p{L}\\p{N}_\\-\\\\/@:$%&+~#';
const SIGLE = new RegExp(`(?<![${LETTRE_OU_LIEN}.])([A-Z]{2,6}[0-9]?)(?![${LETTRE_OU_LIEN}]|\\.[\\p{L}\\p{N}])`, 'gu');
const EXPANSION = /^\s*\(([^()]{3,80})\)/;

function sigles(texte) {
  SIGLE.lastIndex = 0;
  const trouves = [];
  let m = SIGLE.exec(texte);
  while (m) {
    trouves.push({ sigle: m[1], debut: m.index, fin: m.index + m[1].length });
    m = SIGLE.exec(texte);
  }
  return trouves;
}

function estDefini(texte, { debut, fin }) {
  if (texte[debut - 1] === '(' && texte[fin] === ')') return true;
  const suite = EXPANSION.exec(texte.slice(fin, fin + 90));
  return Boolean(suite) && suite[1].trim().split(/\s+/).length >= 2;
}

export const sigleNonDefini = {
  id: 'sigle_non_defini',
  langues: ['fr', 'en'],
  verifier(contexte) {
    const connus = new Set(sigles(contexte.avant || '').map((s) => s.sigle));
    const remarques = [];
    sigles(contexte.texte).forEach((occ) => {
      if (SIGLES_CONNUS.has(occ.sigle) || connus.has(occ.sigle)) return;
      connus.add(occ.sigle);
      if (estDefini(contexte.texte, occ)) return;
      remarques.push({
        debut: occ.debut,
        fin: occ.fin,
        message: { cle: CLE_MESSAGE('sigle_non_defini'), params: { sigle: occ.sigle } },
      });
    });
    return remarques;
  },
};
