import { RENDU_INTEGRE } from './reportTemplates';
import { MARGIN_LIMITS_MM, MARGIN_SIDES, MIN_WRITING_WIDTH_MM, MarginSide, PageMargins, readPageMargins } from './reportPageMargins';

const theme = require('./reportPdfTheme');

export interface Geometrie { PW: number; PH: number; ML: number; MR: number; CW: number; TOP: number; BOTTOM: number }

export const ECART_BANDE_MM = 4;
export const PIED_MIN_MM = 12;
// The built-in header line ends at 36 pt and the footer starts 34 pt above the page end.
const BUILT_IN_MIN_MM = { top: 17, bottom: 15 };
// The distribution mark covers the page down to 19 pt.
const DISTRIBUTION_MARK_MM = 7;

const FORMATS: Record<string, { PW: number; PH: number }> = {
  A4: { PW: theme.PW, PH: theme.PH },
  Letter: { PW: 612, PH: 792 },
};

const MARGES = { min: 5, max: 60 };
const BANDE = { min: 0, max: 80 };

export const mmVersPt = (mm: number): number => (mm * 72) / 25.4;
const ptToMm = (pt: number): number => Math.round((pt * 254) / 72) / 10;

const arrondi = (v: number): number => Math.round(v * 100) / 100;

const objet = (v: unknown): Record<string, any> | null =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, any>) : null;

function nombreBorne(v: unknown, { min, max }: { min: number; max: number }): number | null {
  return typeof v === 'number' && Number.isFinite(v) && v >= min && v <= max ? v : null;
}

function hauteurBande(identite: Record<string, any> | null, bande: 'entete' | 'pied'): number {
  const pages = objet(identite?.pages);
  let h = 0;
  for (const variante of ['corps', 'annexes']) {
    const v = nombreBorne(objet(objet(pages?.[variante])?.[bande])?.hauteur_mm, BANDE);
    if (v !== null && v > h) h = v;
  }
  return h;
}

function defaut(): Geometrie {
  return { PW: theme.PW, PH: theme.PH, ML: theme.MX, MR: theme.MX, CW: theme.CW, TOP: theme.TOP, BOTTOM: theme.BOTTOM };
}

function templateGeometry(contenu: unknown): Geometrie {
  const c = objet(contenu);
  if (!c || c.rendu === RENDU_INTEGRE) return defaut();
  const page = objet(objet(c.style)?.page);
  const marges = objet(page?.marges_mm);
  const identite = objet(c.identite);
  const format = typeof page?.format === 'string' && Object.prototype.hasOwnProperty.call(FORMATS, page.format) ? page.format : 'A4';
  const { PW, PH } = FORMATS[format];

  const marge = (cle: string): number | null => {
    const v = nombreBorne(marges?.[cle], MARGES);
    return v === null ? null : mmVersPt(v);
  };
  const haut = marge('haut');
  const bas = marge('bas');
  const gauche = marge('gauche');
  const droite = marge('droite');
  const entete = hauteurBande(identite, 'entete');
  const pied = hauteurBande(identite, 'pied');

  if (format === 'A4' && haut === null && bas === null && gauche === null && droite === null && !entete && !pied) return defaut();

  const ML = gauche ?? theme.MX;
  const MR = droite ?? theme.MX;
  const top = Math.max(haut ?? theme.TOP, entete ? mmVersPt(entete + ECART_BANDE_MM) : 0);
  const reserveBas = Math.max(bas ?? theme.PH - theme.BOTTOM, pied ? mmVersPt(pied + ECART_BANDE_MM) : 0, mmVersPt(PIED_MIN_MM));

  return {
    PW, PH,
    ML: arrondi(ML), MR: arrondi(MR),
    CW: arrondi(PW - ML - MR),
    TOP: arrondi(top),
    BOTTOM: arrondi(PH - reserveBas),
  };
}

export interface PageLayout {
  width_mm: number;
  height_mm: number;
  margins_mm: Record<MarginSide, number>;
  min_mm: Record<MarginSide, number>;
  max_mm: number;
  min_writing_width_mm: number;
}

export function pageLayout(content: unknown): PageLayout {
  const c = objet(content);
  const base = templateGeometry(content);
  const min: Record<MarginSide, number> = { top: DISTRIBUTION_MARK_MM, right: MARGIN_LIMITS_MM.min, bottom: PIED_MIN_MM, left: MARGIN_LIMITS_MM.min };
  if (!c || c.rendu === RENDU_INTEGRE) {
    Object.assign(min, BUILT_IN_MIN_MM);
  } else {
    const header = hauteurBande(objet(c.identite), 'entete');
    const footer = hauteurBande(objet(c.identite), 'pied');
    if (header) min.top = Math.max(min.top, Math.ceil(header + ECART_BANDE_MM));
    if (footer) min.bottom = Math.max(min.bottom, Math.ceil(footer + ECART_BANDE_MM));
  }
  return {
    width_mm: ptToMm(base.PW),
    height_mm: ptToMm(base.PH),
    margins_mm: { top: ptToMm(base.TOP), right: ptToMm(base.MR), bottom: ptToMm(base.PH - base.BOTTOM), left: ptToMm(base.ML) },
    min_mm: min,
    max_mm: MARGIN_LIMITS_MM.max,
    min_writing_width_mm: Math.min(MIN_WRITING_WIDTH_MM, Math.floor(ptToMm(base.CW))),
  };
}

// Mirrored by effectiveMargins in the editor: both must give the same page.
export function effectiveMargins(layout: PageLayout, margins: PageMargins | null): Record<MarginSide, number> {
  const result = { ...layout.margins_mm };
  if (!margins) return result;
  for (const side of MARGIN_SIDES) {
    const value = margins[side];
    if (value !== undefined) result[side] = Math.max(layout.min_mm[side], value);
  }
  for (const side of ['right', 'left'] as const) {
    const missing = layout.min_writing_width_mm - (layout.width_mm - result.left - result.right);
    if (missing > 0) result[side] = Math.max(layout.min_mm[side], result[side] - missing);
  }
  return result;
}

export function geometrie(contenu: unknown): Geometrie {
  const base = templateGeometry(contenu);
  const stored = objet(objet(contenu)?.report_margins_mm);
  const margins = stored && readPageMargins({ get: (key) => stored[key.slice('page_margin_'.length)] });
  if (!margins) return base;
  const layout = pageLayout(contenu);
  const effective = effectiveMargins(layout, margins);
  const pt = (side: MarginSide, current: number): number => (effective[side] === layout.margins_mm[side] ? current : mmVersPt(effective[side]));
  const ML = pt('left', base.ML);
  const MR = pt('right', base.MR);
  return {
    PW: base.PW,
    PH: base.PH,
    ML: arrondi(ML),
    MR: arrondi(MR),
    CW: arrondi(base.PW - ML - MR),
    TOP: arrondi(pt('top', base.TOP)),
    BOTTOM: arrondi(base.PH - pt('bottom', base.PH - base.BOTTOM)),
  };
}
