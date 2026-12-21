import { EXTENSIONS_FICHIER, NOMS_NON_FICHIERS, PREFIXES_NON_HOTE, DOMAINES_NON_COMPTE } from '../lexiques';
import { correspondances } from '../outils';

const HOTE = /(?<![\p{L}\p{N}_\\/.:@-])([A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+)(?![\p{L}\p{N}_-]|\.[\p{L}\p{N}]|\\)/gu;
const COMPTE = /(?<![\p{L}\p{N}_\\:/.-])([A-Z][A-Z0-9_-]+)\\([\p{L}\p{N}_$](?:[\p{L}\p{N}._$-]*[\p{L}\p{N}_$])?)(?![\\\p{L}\p{N}_$])/gu;
const FICHIER = new RegExp(
  `(?<![\\p{L}\\p{N}_.$-])([\\p{L}\\p{N}_$][\\p{L}\\p{N}_.$-]*?\\.(${EXTENSIONS_FICHIER.join('|')}))(?![\\p{L}\\p{N}_$-]|\\.[\\p{L}\\p{N}])`,
  'giu',
);
const IDENTIFIANT_TECHNIQUE = /^[TSGM]\d{3,4}$/;

export const cleTerme = (type, valeur) => `${type}\u0000${valeur}`;

function hotes(texte, sortie) {
  correspondances(HOTE, texte).forEach((m) => {
    const premier = m[1].split('-')[0];
    if (PREFIXES_NON_HOTE.has(premier) || IDENTIFIANT_TECHNIQUE.test(premier)) return;
    sortie.push({ type: 'hote', valeur: m[1], debut: m.index, fin: m.index + m[1].length });
  });
}

function comptes(texte, sortie) {
  correspondances(COMPTE, texte).forEach((m) => {
    if (DOMAINES_NON_COMPTE.has(m[1])) return;
    sortie.push({ type: 'compte', valeur: m[0], debut: m.index, fin: m.index + m[0].length });
  });
}

function fichiers(texte, sortie) {
  correspondances(FICHIER, texte).forEach((m) => {
    const extension = m[2].toLowerCase();
    const nom = m[1].slice(0, m[1].length - extension.length - 1).toLowerCase();
    if (extension === 'js' && NOMS_NON_FICHIERS.has(nom)) return;
    sortie.push({ type: 'fichier', valeur: m[1], debut: m.index, fin: m.index + m[1].length });
  });
}

export function candidatsDeContexte(contexte) {
  const sortie = [];
  hotes(contexte.texte, sortie);
  comptes(contexte.texte, sortie);
  fichiers(contexte.texte, sortie);
  return sortie.sort((a, b) => a.debut - b.debut);
}

export function termesUniques(contextes) {
  const vus = new Set();
  const termes = [];
  contextes.forEach((contexte) => {
    candidatsDeContexte(contexte).forEach(({ type, valeur }) => {
      const cle = cleTerme(type, valeur);
      if (vus.has(cle)) return;
      vus.add(cle);
      termes.push({ type, valeur });
    });
  });
  return termes;
}
