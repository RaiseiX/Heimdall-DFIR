import { RENDU_INTEGRE } from './reportTemplates';
import { POLICES, nomPdf } from './reportFonts';

const { STYLE_BLOCS, PALETTE_DEFAUT: PALETTE_RENDU, texteSur } = require('./reportRichRenderer');
const { CW, TOP, BOTTOM } = require('./reportPdfTheme');

export const STYLE_DEFAUT: any = Object.freeze({
  polices: Object.freeze({ corps: 'liberation-sans', titres: 'liberation-sans', mono: 'ibm-plex-mono' }),
  corps: Object.freeze({ taille_pt: 10, interligne: 1.4, couleur: '#16181D' }),
  titres: Object.freeze({
    h1: Object.freeze({ taille_pt: 16, couleur: '#16181D', graisse: 'grasse' }),
    h2: Object.freeze({ taille_pt: 13, couleur: '#16181D', graisse: 'grasse' }),
    h3: Object.freeze({ taille_pt: 11, couleur: '#16181D', graisse: 'grasse' }),
  }),
  accent: '#6E56CF',
  page: Object.freeze({
    format: 'A4',
    marges_mm: Object.freeze({ haut: 20, bas: 20, gauche: 20, droite: 20 }),
  }),
});

export const EXCLUES_ETAPE_2: readonly string[] = [
  'page.format',
  'page.marges_mm.haut',
  'page.marges_mm.bas',
  'page.marges_mm.gauche',
  'page.marges_mm.droite',
  'palette',
];

const CLASSE_CSS: Record<string, string> = { sans: 'sans-serif', serif: 'serif', mono: 'monospace' };

const estObjet = (v: unknown): v is Record<string, any> => typeof v === 'object' && v !== null && !Array.isArray(v);
const CLES_INTERDITES = new Set(['__proto__', 'constructor', 'prototype']);
const CLES_TYPOGRAPHIQUES = ['polices', 'corps', 'titres'];

function fusionner(base: any, ajout: any): any {
  if (Array.isArray(ajout)) return ajout.map((e) => fusionner(undefined, e));
  if (!estObjet(ajout)) return ajout;
  const sortie: Record<string, any> = estObjet(base) ? { ...base } : {};
  for (const k of Object.keys(sortie)) sortie[k] = fusionner(undefined, sortie[k]);
  for (const k of Object.keys(ajout)) {
    if (CLES_INTERDITES.has(k)) continue;
    sortie[k] = fusionner(sortie[k], ajout[k]);
  }
  return sortie;
}

export function resoudreStyle(contenu: unknown): any | null {
  if (!estObjet(contenu)) return null;
  if (contenu.rendu === RENDU_INTEGRE) return null;
  const style = estObjet(contenu.style) ? contenu.style : {};
  const typographique = CLES_TYPOGRAPHIQUES.some((k) => estObjet(style[k]) && Object.keys(style[k]).length > 0);
  if (!typographique) return null;
  return fusionner(STYLE_DEFAUT, style);
}

const police = (cle: string) => {
  const p = POLICES[cle];
  if (!p) throw new Error('police inconnue');
  return p;
};

const familleCss = (cle: string) => {
  const p = police(cle);
  return `"${p.famille}", ${CLASSE_CSS[p.classe]}`;
};

const arrondi05 = (v: number) => Math.round(v * 2) / 2;
const RE_COULEUR = /^#[0-9a-fA-F]{6}$/;
const estPolice = (v: unknown) => typeof v === 'string' && Object.prototype.hasOwnProperty.call(POLICES, v);
const estCouleur = (v: unknown) => typeof v === 'string' && RE_COULEUR.test(v);
const entre = (min: number, max: number) => (v: unknown) => typeof v === 'number' && Number.isFinite(v) && v >= min && v <= max;
const estGraisse = (v: unknown) => v === 'normale' || v === 'grasse';
const pt = (v: number) => `${v}pt`;
const NIVEAUX: Record<string, 1 | 2 | 3> = { h1: 1, h2: 2, h3: 3 };

export interface Propriete {
  chemin: string;
  css: string;
  valide: (valeur: unknown) => boolean;
  versCss: (valeur: any) => string;
  versPdf: (pdf: any, valeur: any, style: any) => void;
}

const titre = (h: 'h1' | 'h2' | 'h3'): Propriete[] => {
  const n = NIVEAUX[h];
  return [
    {
      chemin: `titres.${h}.taille_pt`, css: `--rpt-${h}-taille`, valide: entre(8, 48),
      versCss: pt, versPdf: (pdf, v) => { pdf.tailleTitres[n] = v; },
    },
    {
      chemin: `titres.${h}.couleur`, css: `--rpt-${h}-couleur`, valide: estCouleur,
      versCss: String, versPdf: (pdf, v) => { pdf.couleursTitres[n] = v; },
    },
    {
      chemin: `titres.${h}.graisse`, css: `--rpt-${h}-graisse`, valide: estGraisse,
      versCss: (v) => (v === 'grasse' ? '700' : '400'), versPdf: (pdf, v) => { pdf.grasTitres[n] = v === 'grasse'; },
    },
  ];
};

export const PROPRIETES: readonly Propriete[] = [
  {
    chemin: 'polices.corps', css: '--rpt-police-corps', valide: estPolice,
    versCss: familleCss,
    versPdf: (pdf, v) => {
      police(v);
      pdf.polices.normal = nomPdf(v, 'normal');
      pdf.polices.gras = nomPdf(v, 'gras');
      pdf.polices.italique = nomPdf(v, 'italique');
      pdf.polices.grasItalique = nomPdf(v, 'grasItalique');
    },
  },
  {
    chemin: 'polices.titres', css: '--rpt-police-titres', valide: estPolice,
    versCss: familleCss,
    versPdf: (pdf, v) => {
      police(v);
      pdf.polices.titres = nomPdf(v, 'normal');
      pdf.polices.titresGras = nomPdf(v, 'gras');
      pdf.polices.titresItalique = nomPdf(v, 'italique');
      pdf.polices.titresGrasItalique = nomPdf(v, 'grasItalique');
    },
  },
  {
    chemin: 'polices.mono', css: '--rpt-police-mono', valide: estPolice,
    versCss: familleCss,
    versPdf: (pdf, v) => {
      police(v);
      pdf.polices.code = nomPdf(v, 'normal');
      pdf.polices.codeGras = nomPdf(v, 'gras');
    },
  },
  {
    chemin: 'corps.taille_pt', css: '--rpt-corps-taille', valide: entre(6, 24),
    versCss: pt,
    versPdf: (pdf, v) => {
      pdf.taille = v;
      pdf.tailleCode = arrondi05((v * STYLE_BLOCS.tailleCode) / STYLE_BLOCS.taille);
    },
  },
  {
    chemin: 'corps.interligne', css: '--rpt-corps-interligne', valide: entre(0.8, 3),
    versCss: String, versPdf: (pdf, v) => { pdf.interligneFacteur = v; },
  },
  {
    chemin: 'corps.couleur', css: '--rpt-corps-couleur', valide: estCouleur,
    versCss: String, versPdf: (pdf, v) => { pdf.couleurs.texte = v; },
  },
  ...titre('h1'),
  ...titre('h2'),
  ...titre('h3'),
  {
    chemin: 'accent', css: '--rpt-accent', valide: estCouleur,
    versCss: String, versPdf: (pdf, v) => { pdf.couleurs.citation = v; },
  },
];

const lire = (style: any, chemin: string): any => chemin.split('.').reduce((a, k) => (a == null ? undefined : a[k]), style);

function valeurSure(style: any, p: Propriete): any {
  const v = lire(style, p.chemin);
  if (v === undefined) throw new Error(`style incomplet: ${p.chemin}`);
  return p.valide(v) ? v : lire(STYLE_DEFAUT, p.chemin);
}

export function styleVersCss(style: any | null, geo?: { CW: number; TOP: number; BOTTOM: number } | null): Record<string, string> | null {
  if (!style && !geo) return null;
  const css: Record<string, string> = {};
  if (style) for (const p of PROPRIETES) css[p.css] = p.versCss(valeurSure(style, p));
  const largeur = geo ? geo.CW : CW;
  const hauteur = geo ? geo.BOTTOM - geo.TOP : BOTTOM - TOP;
  css['--rpt-largeur-utile'] = pt(Math.round(largeur * 100) / 100);
  css['--rpt-hauteur-utile'] = pt(Math.round(hauteur * 100) / 100);
  return css;
}

export function styleVersPdf(style: any | null): any {
  if (!style) return STYLE_BLOCS;
  const pdf: any = {
    ...STYLE_BLOCS,
    polices: { ...STYLE_BLOCS.polices },
    tailleTitres: { ...STYLE_BLOCS.tailleTitres },
    couleurs: { ...STYLE_BLOCS.couleurs },
    couleursTitres: {},
    grasTitres: {},
    unicode: true,
  };
  const cles = new Set<string>();
  for (const p of PROPRIETES) {
    const v = valeurSure(style, p);
    p.versPdf(pdf, v, style);
    if (p.chemin.startsWith('polices.')) cles.add(v);
  }
  pdf.cles = Array.from(cles);
  return pdf;
}

export interface EntreePalette { couleur: string; texte: string; }

export const PALETTE_DEFAUT: readonly EntreePalette[] = PALETTE_RENDU;

const COULEURS_PALETTE = 12;

export function resoudrePalette(contenu: unknown): EntreePalette[] {
  const style = estObjet(contenu) && estObjet(contenu.style) ? contenu.style : {};
  const saisie = Array.isArray(style.palette) ? style.palette : [];
  return Array.from({ length: COULEURS_PALETTE }, (_, i) => {
    const valeur = saisie[i];
    if (estCouleur(valeur)) return { couleur: valeur as string, texte: texteSur(valeur) as string };
    return { ...PALETTE_DEFAUT[i] };
  });
}

export function paletteVersCss(palette: readonly EntreePalette[]): Record<string, string> {
  const css: Record<string, string> = {};
  palette.forEach((e, i) => {
    css[`--rpt-palette-${i}`] = e.couleur;
    css[`--rpt-palette-texte-${i}`] = e.texte;
  });
  return css;
}
