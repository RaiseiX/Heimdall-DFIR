import { compterFigures } from './imageRapport.js';
import { compterTableaux } from './tableauxRapport.js';
import { compterNotes } from './noteBasPage.js';

const NIVEAUX = [1, 2, 3];

export function numeroterTitres(niveaux) {
  if (!Array.isArray(niveaux)) return [];
  const compteurs = [0, 0, 0];
  return niveaux.map((niveau) => {
    const rang = NIVEAUX.includes(niveau) ? niveau : 1;
    for (let i = 0; i < rang - 1; i += 1) if (compteurs[i] === 0) compteurs[i] = 1;
    compteurs[rang - 1] += 1;
    for (let i = rang; i < compteurs.length; i += 1) compteurs[i] = 0;
    return compteurs.slice(0, rang).join('.');
  });
}

export function compterFragment(fragment) {
  return {
    figures: compterFigures(fragment),
    tableaux: compterTableaux(fragment),
    notes: compterNotes(fragment),
  };
}

export function compteursDocument(doc, cles, { fragment } = {}) {
  const compteurs = {};
  let figures = 0;
  let tableaux = 0;
  let notes = 0;
  (cles || []).forEach((cle) => {
    compteurs[cle] = { figures, tableaux, notes };
    if (!doc || typeof fragment !== 'function') return;
    const compte = compterFragment(doc.getXmlFragment(fragment(cle)));
    figures += compte.figures;
    tableaux += compte.tableaux;
    notes += compte.notes;
  });
  return compteurs;
}
