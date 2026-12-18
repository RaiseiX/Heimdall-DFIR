import { CHAMPS_DYNAMIQUES } from './reportTemplates';

const { nettoyerTexteUnicode } = require('./reportTexte');

export interface ContexteChamps {
  structure: string;
  affaire: string;
  version: string;
  date: string;
  auteur: string;
  diffusion: string;
  page: string;
  pages: string;
}

const RE_CHAMP = /\{\{([^{}]*)\}\}/g;

function valeur(ctx: ContexteChamps, nom: string): string {
  if (!Object.prototype.hasOwnProperty.call(ctx, nom)) return '';
  const v = (ctx as unknown as Record<string, unknown>)[nom];
  return v == null ? '' : String(v);
}

export function remplirChamps(texte: string, ctx: ContexteChamps): string {
  if (typeof texte !== 'string') return '';
  let sortie = '';
  let debut = 0;
  for (const m of texte.matchAll(RE_CHAMP)) {
    const index = m.index ?? 0;
    sortie += nettoyerTexteUnicode(texte.slice(debut, index));
    const nom = m[1];
    sortie += nettoyerTexteUnicode(CHAMPS_DYNAMIQUES.includes(nom) ? valeur(ctx, nom) : m[0]);
    debut = index + m[0].length;
  }
  return sortie + nettoyerTexteUnicode(texte.slice(debut));
}
