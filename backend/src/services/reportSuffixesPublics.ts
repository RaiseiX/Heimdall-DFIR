import fs from 'fs';
import path from 'path';

export const FICHIER_SUFFIXES = path.resolve(__dirname, '..', '..', 'assets', 'public-suffix', 'public_suffix_list.dat');

interface Regles {
  exactes: Set<string>;
  jokers: Set<string>;
  exceptions: Set<string>;
}

let cache: Regles | null = null;

function enAscii(nom: string): string | null {
  const bas = nom.toLowerCase();
  if (/^[a-z0-9.-]+$/.test(bas)) return bas;
  try {
    const h = new URL(`http://${bas}/`).hostname;
    return h || null;
  } catch {
    return null;
  }
}

function charger(): Regles {
  if (cache) return cache;
  const regles: Regles = { exactes: new Set(), jokers: new Set(), exceptions: new Set() };
  const texte = fs.readFileSync(FICHIER_SUFFIXES, 'utf8');
  for (const brute of texte.split(/\r?\n/)) {
    const ligne = brute.trim().split(/\s+/)[0];
    if (!ligne || ligne.startsWith('//')) continue;
    if (ligne.startsWith('!')) {
      const n = enAscii(ligne.slice(1));
      if (n) regles.exceptions.add(n);
    } else if (ligne.startsWith('*.')) {
      const n = enAscii(ligne.slice(2));
      if (n) regles.jokers.add(n);
    } else {
      const n = enAscii(ligne);
      if (n) regles.exactes.add(n);
    }
  }
  cache = regles;
  return regles;
}

export function estSuffixePublic(domaineNormalise: string): boolean {
  if (typeof domaineNormalise !== 'string') return false;
  const brut = domaineNormalise.trim().replace(/\.$/, '');
  if (!brut) return false;
  const d = enAscii(brut);
  if (!d) return false;
  const regles = charger();
  if (regles.exceptions.has(d)) return false;
  if (regles.exactes.has(d)) return true;
  const point = d.indexOf('.');
  if (point === -1) return true;
  return regles.jokers.has(d.slice(point + 1));
}
