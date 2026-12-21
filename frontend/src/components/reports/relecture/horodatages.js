import { FUSEAUX_ABREVIATIONS, MARQUEURS_DUREE } from './lexiques';

const MOTIF = new RegExp(
  '(?<![\\p{N}.:/\\-])'
  + '(?:(\\d{4})-(\\d{2})-(\\d{2})[T\\s]\\s*|(\\d{1,2})/(\\d{1,2})/(\\d{4})[\\sT]+(?:(?:à|at)\\s+)?)?'
  + '(\\d{1,2})(?:\\s?h\\s?|:)(\\d{2})(?::(\\d{2}))?(?:[.,]\\d+)?(?![\\p{N}:])',
  'giu',
);
const AMPM = /^\s?(am|pm)(?![\p{L}])/iu;
const Z = /^Z(?![\p{L}\p{N}])/;
const DECALAGE_NUMERIQUE = /^\s?([+-])(\d{2}):?(\d{2})(?![\p{N}])/u;
const ABREVIATION = /^\s*(UTC|GMT|CEST|CET)(?:\s?([+-])(\d{1,2})(?::?(\d{2}))?(?![\p{N}]))?(?![\p{L}])/u;

const jourValide = (a, m, j) => {
  if (m < 1 || m > 12 || j < 1 || j > 31) return false;
  const d = new Date(Date.UTC(a, m - 1, j));
  return d.getUTCFullYear() === a && d.getUTCMonth() === m - 1 && d.getUTCDate() === j;
};

function etiquette(decalage) {
  if (decalage === 0) return 'UTC';
  const signe = decalage < 0 ? '-' : '+';
  const abs = Math.abs(decalage);
  const h = Math.floor(abs / 60);
  const mi = abs % 60;
  return `UTC${signe}${h}${mi ? `:${String(mi).padStart(2, '0')}` : ''}`;
}

function lireFuseau(reste, avecDate) {
  const z = Z.exec(reste);
  if (z) return { longueur: z[0].length, fuseau: 'UTC', decalageMin: 0 };
  if (avecDate) {
    const n = DECALAGE_NUMERIQUE.exec(reste);
    if (n) {
      const h = Number(n[2]);
      const mi = Number(n[3]);
      if (h <= 14 && mi <= 59) {
        const decalage = (n[1] === '-' ? -1 : 1) * (h * 60 + mi);
        return { longueur: n[0].length, fuseau: etiquette(decalage), decalageMin: decalage };
      }
    }
  }
  const a = ABREVIATION.exec(reste);
  if (!a) return null;
  if (a[2]) {
    const h = Number(a[3]);
    const mi = a[4] ? Number(a[4]) : 0;
    if (a[1] !== 'UTC' && a[1] !== 'GMT') return null;
    if (h > 14 || mi > 59) return null;
    const decalage = (a[2] === '-' ? -1 : 1) * (h * 60 + mi);
    return { longueur: a[0].length, fuseau: etiquette(decalage), decalageMin: decalage };
  }
  const decalage = FUSEAUX_ABREVIATIONS[a[1]];
  return { longueur: a[0].length, fuseau: a[1] === 'GMT' ? 'UTC' : a[1], decalageMin: decalage };
}

export function trouverHorodatages(texte) {
  const resultat = [];
  MOTIF.lastIndex = 0;
  let m = MOTIF.exec(texte);
  while (m) {
    const debut = m.index;
    let h = Number(m[7]);
    const mi = Number(m[8]);
    const s = m[9] === undefined ? null : Number(m[9]);
    let date = null;
    let valide = h <= 23 && mi <= 59 && (s === null || s <= 59);
    if (m[1]) date = { a: Number(m[1]), m: Number(m[2]), j: Number(m[3]) };
    else if (m[4]) date = { a: Number(m[6]), m: Number(m[5]), j: Number(m[4]) };
    if (date && !jourValide(date.a, date.m, date.j)) valide = false;
    let fin = debut + m[0].length;
    if (valide && !date && MARQUEURS_DUREE.test(texte.slice(Math.max(0, debut - 40), debut))) valide = false;
    if (valide) {
      const ampm = AMPM.exec(texte.slice(fin));
      if (ampm) {
        if (h < 1 || h > 12) valide = false;
        else {
          const pm = ampm[1].toLowerCase() === 'pm';
          h = (h % 12) + (pm ? 12 : 0);
          fin += ampm[0].length;
        }
      }
    }
    if (valide) {
      const fuseau = lireFuseau(texte.slice(fin), Boolean(date));
      if (fuseau) fin += fuseau.longueur;
      const horo = { debut, fin, texte: texte.slice(debut, fin), h, mi, s, precision: s === null ? 'minute' : 'seconde', fuseau: fuseau ? fuseau.fuseau : null, decalageMin: fuseau ? fuseau.decalageMin : null };
      if (date) {
        horo.date = date;
        horo.instant = Date.UTC(date.a, date.m - 1, date.j, h, mi, s || 0) - (horo.decalageMin || 0) * 60000;
      }
      resultat.push(horo);
    }
    MOTIF.lastIndex = Math.max(MOTIF.lastIndex, valide ? fin : debut + m[0].length);
    m = MOTIF.exec(texte);
  }
  return resultat;
}
