import { decoderEntites } from './xml';

const { nettoyerTexteUnicode } = require('../reportTexte');

const RE_RESIDUS = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]/g;
const RE_SUBSTITUTS = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g;

function nettoyerBrut(brut: string): string {
  const s = nettoyerTexteUnicode(String(brut ?? '').replace(/[\r\n\t\u000b\u000c]+/g, ' '));
  return s.replace(RE_RESIDUS, '').replace(RE_SUBSTITUTS, '');
}

export function nettoyerTexte(brut: string, max?: number): string {
  let s = nettoyerBrut(brut).replace(/\s+/g, ' ').trim();
  if (max !== undefined) {
    const points = Array.from(s);
    if (points.length > max) s = points.slice(0, max).join('').trim();
  }
  return s;
}

export function texteDocument(brut: string): string {
  return nettoyerBrut(decoderEntites(brut)).replace(/[{}]/g, (c) => (c === '{' ? '(' : ')'));
}

export function tronquerChamps(s: string, max: number): { texte: string; tronque: boolean } {
  const points = Array.from(s);
  if (points.length <= max) return { texte: s, tronque: false };
  let coupe = points.slice(0, max).join('');
  const ouvre = coupe.lastIndexOf('{{');
  if (ouvre > coupe.lastIndexOf('}}')) coupe = coupe.slice(0, ouvre);
  return { texte: coupe.trim(), tronque: true };
}
