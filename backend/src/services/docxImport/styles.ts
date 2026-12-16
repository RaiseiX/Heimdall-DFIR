import { POLICES } from '../reportFonts';
import { Rapport } from './rapport';
import { Noeud, attrNoeud, enfantsNommes, premierEnfant, racine } from './xml';
import { nettoyerTexte } from './texte';

const EQUIVALENCES: Record<string, string> = {
  calibri: 'carlito',
  'calibri light': 'carlito',
  cambria: 'caladea',
  arial: 'liberation-sans',
  helvetica: 'liberation-sans',
  'times new roman': 'liberation-serif',
  times: 'liberation-serif',
  'courier new': 'ibm-plex-mono',
  courier: 'ibm-plex-mono',
};

const TABLE_POLICES: Map<string, string> = (() => {
  const m = new Map<string, string>(Object.entries(EQUIVALENCES));
  for (const [cle, p] of Object.entries(POLICES)) m.set(p.famille.toLowerCase(), cle);
  return m;
})();

export function policeDuCatalogue(nom: string): string | null {
  return TABLE_POLICES.get(nom.trim().toLowerCase()) ?? null;
}

export interface Theme { majeure: string | null; mineure: string | null }

export function lireTheme(arbre: Noeud[] | null): Theme {
  const sortie: Theme = { majeure: null, mineure: null };
  if (!arbre) return sortie;
  const theme = racine(arbre, 'a:theme');
  const elements = theme && premierEnfant(theme, 'a:themeElements');
  const schema = elements && premierEnfant(elements, 'a:fontScheme');
  if (!schema) return sortie;
  const lire = (nom: string) => {
    const f = premierEnfant(schema, nom);
    const latin = f && premierEnfant(f, 'a:latin');
    return latin ? attrNoeud(latin, 'typeface') ?? null : null;
  };
  sortie.majeure = lire('a:majorFont');
  sortie.mineure = lire('a:minorFont');
  return sortie;
}

export interface ProprietesStyle {
  police: string | null;
  tailleDemiPoints: number | null;
  couleur: string | null;
  gras: boolean | null;
}

const VIDE = (): ProprietesStyle => ({ police: null, tailleDemiPoints: null, couleur: null, gras: null });

function lirePolice(rPr: Noeud, theme: Theme): string | null {
  const f = premierEnfant(rPr, 'w:rFonts');
  if (!f) return null;
  const direct = attrNoeud(f, 'w:ascii') ?? attrNoeud(f, 'w:hAnsi');
  if (direct) return direct;
  const t = attrNoeud(f, 'w:asciiTheme') ?? attrNoeud(f, 'w:hAnsiTheme');
  if (!t) return null;
  return /^major/i.test(t) ? theme.majeure : /^minor/i.test(t) ? theme.mineure : null;
}

export function lireProprietes(rPr: Noeud | null, theme: Theme): ProprietesStyle {
  const p = VIDE();
  if (!rPr) return p;
  p.police = lirePolice(rPr, theme);
  const sz = premierEnfant(rPr, 'w:sz');
  const v = sz ? attrNoeud(sz, 'w:val') : undefined;
  if (v && /^\d{1,4}$/.test(v)) p.tailleDemiPoints = parseInt(v, 10);
  const c = premierEnfant(rPr, 'w:color');
  const cv = c ? attrNoeud(c, 'w:val') : undefined;
  if (cv && /^[0-9a-fA-F]{6}$/.test(cv)) p.couleur = `#${cv.toLowerCase()}`;
  const b = premierEnfant(rPr, 'w:b');
  if (b) {
    const bv = (attrNoeud(b, 'w:val') ?? '1').toLowerCase();
    p.gras = !['0', 'false', 'off'].includes(bv);
  }
  return p;
}

export interface StylesLus {
  defauts: ProprietesStyle;
  normal: ProprietesStyle | null;
  titres: Array<ProprietesStyle | null>;
  autres: number;
}

export function lireStyles(arbre: Noeud[] | null, theme: Theme): StylesLus {
  const sortie: StylesLus = { defauts: VIDE(), normal: null, titres: [null, null, null], autres: 0 };
  if (!arbre) return sortie;
  const racineStyles = racine(arbre, 'w:styles');
  if (!racineStyles) return sortie;
  const dd = premierEnfant(racineStyles, 'w:docDefaults');
  const rpd = dd && premierEnfant(dd, 'w:rPrDefault');
  const rpr = rpd && premierEnfant(rpd, 'w:rPr');
  sortie.defauts = lireProprietes(rpr, theme);
  for (const s of enfantsNommes(racineStyles, 'w:style')) {
    const id = (attrNoeud(s, 'w:styleId') ?? '').toLowerCase();
    const nomNode = premierEnfant(s, 'w:name');
    const nom = (nomNode ? attrNoeud(nomNode, 'w:val') ?? '' : '').toLowerCase();
    const props = lireProprietes(premierEnfant(s, 'w:rPr'), theme);
    const niveau = /^(?:heading|titre)\s?([1-3])$/.exec(id) ?? /^(?:heading|titre)\s?([1-3])$/.exec(nom);
    if (id === 'normal' || nom === 'normal') sortie.normal = sortie.normal ?? props;
    else if (niveau) {
      const i = parseInt(niveau[1], 10) - 1;
      sortie.titres[i] = sortie.titres[i] ?? props;
    } else sortie.autres += 1;
  }
  return sortie;
}

export function resoudrePolice(nom: string | null, role: string, rapport: Rapport): string | null {
  if (!nom) return null;
  const cle = policeDuCatalogue(nom);
  if (!cle) rapport.ajouter(`police ${role}`, `police "${nettoyerTexte(nom, 60)}" absente du catalogue, police par defaut conservee`, 'police_inconnue');
  return cle;
}
