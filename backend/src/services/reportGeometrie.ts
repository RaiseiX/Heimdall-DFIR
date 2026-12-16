import { RENDU_INTEGRE } from './reportTemplates';

const theme = require('./reportPdfTheme');

export interface Geometrie { PW: number; PH: number; ML: number; MR: number; CW: number; TOP: number; BOTTOM: number }

export const ECART_BANDE_MM = 4;
export const PIED_MIN_MM = 12;

const FORMATS: Record<string, { PW: number; PH: number }> = {
  A4: { PW: theme.PW, PH: theme.PH },
  Letter: { PW: 612, PH: 792 },
};

const MARGES = { min: 5, max: 60 };
const BANDE = { min: 0, max: 80 };

export const mmVersPt = (mm: number): number => (mm * 72) / 25.4;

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

export function geometrie(contenu: unknown): Geometrie {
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
