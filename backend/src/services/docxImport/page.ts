import { Rapport } from './rapport';
import { Noeud, analyserTexteXml, attrNoeud, enfantsNommes, premierEnfant, racine } from './xml';

export interface RefsBande { defaut?: string; premiere?: string; paire?: string }

export interface Section {
  format: 'A4' | 'Letter' | null;
  largeurMm: number;
  hauteurMm: number;
  marges: Partial<Record<'haut' | 'bas' | 'gauche' | 'droite', number>>;
  margesMm: { gauche: number; droite: number };
  distanceEnteteMm: number;
  distancePiedMm: number;
  premierePageDistincte: boolean;
  entetes: RefsBande;
  pieds: RefsBande;
}

const TWIPS_MM = 25.4 / 1440;
const FORMATS = {
  A4: { l: 11906, h: 16838, mm: [210, 297] as [number, number] },
  Letter: { l: 12240, h: 15840, mm: [215.9, 279.4] as [number, number] },
};
const TOLERANCE = 0.03;
const MARGE_DEFAUT_MM = 25;

export const arrondi = (v: number): number => Math.round(v * 100) / 100;

function twips(v: string | undefined): number | null {
  if (v === undefined || !/^-?\d{1,6}$/.test(v)) return null;
  return parseInt(v, 10);
}

export function dernierSectPr(texte: string): string | null {
  const re = /<(\/?)w:sectPr(?=[\s>/])[^>]*>/g;
  let profondeur = 0;
  let debut = -1;
  let dernier: string | null = null;
  let m: RegExpExecArray | null;
  while ((m = re.exec(texte)) !== null) {
    const fermant = m[1] === '/';
    const autoFermant = m[0].endsWith('/>');
    if (fermant) {
      profondeur -= 1;
      if (profondeur === 0 && debut >= 0) dernier = texte.slice(debut, m.index + m[0].length);
      if (profondeur < 0) profondeur = 0;
    } else if (autoFermant) {
      if (profondeur === 0) dernier = m[0];
    } else {
      if (profondeur === 0) debut = m.index;
      profondeur += 1;
    }
  }
  return dernier;
}

function formatLePlusProche(l: number, h: number): 'A4' | 'Letter' | null {
  for (const [nom, f] of Object.entries(FORMATS) as Array<['A4' | 'Letter', typeof FORMATS.A4]>) {
    if (Math.abs(l - f.l) / f.l <= TOLERANCE && Math.abs(h - f.h) / f.h <= TOLERANCE) return nom;
  }
  return null;
}

export function lireSection(texteSectPr: string | null, rapport: Rapport): Section {
  const section: Section = {
    format: null, largeurMm: FORMATS.A4.mm[0], hauteurMm: FORMATS.A4.mm[1], marges: {},
    margesMm: { gauche: MARGE_DEFAUT_MM, droite: MARGE_DEFAUT_MM },
    distanceEnteteMm: 12.5, distancePiedMm: 12.5, premierePageDistincte: false, entetes: {}, pieds: {},
  };
  if (!texteSectPr) return section;
  const arbre = analyserTexteXml(texteSectPr);
  const sp: Noeud | null = racine(arbre, 'w:sectPr');
  if (!sp) return section;

  const taille = premierEnfant(sp, 'w:pgSz');
  if (taille) {
    let l = twips(attrNoeud(taille, 'w:w'));
    let h = twips(attrNoeud(taille, 'w:h'));
    if (l && h && l > 0 && h > 0) {
      const paysage = attrNoeud(taille, 'w:orient') === 'landscape' || l > h;
      if (paysage) {
        rapport.ajouter('format de page', 'orientation paysage non reprise', 'format_page');
        [l, h] = [Math.min(l, h), Math.max(l, h)];
      }
      const f = formatLePlusProche(l, h);
      if (f) {
        section.format = f;
        [section.largeurMm, section.hauteurMm] = FORMATS[f].mm;
      } else {
        section.format = 'A4';
        rapport.ajouter('format de page', `format ${arrondi(l * TWIPS_MM)} x ${arrondi(h * TWIPS_MM)} mm absent du catalogue, A4 retenu`, 'format_page');
      }
    } else {
      rapport.ajouter('format de page', 'dimensions illisibles, format par defaut conserve', 'format_page');
    }
  }

  const pgMar = premierEnfant(sp, 'w:pgMar');
  if (pgMar) {
    for (const [cle, attr] of [['haut', 'w:top'], ['bas', 'w:bottom'], ['gauche', 'w:left'], ['droite', 'w:right']] as const) {
      const brut = attrNoeud(pgMar, attr);
      if (brut === undefined) continue;
      const t = twips(brut);
      if (t === null || t < 0) {
        rapport.ajouter(`marge ${cle}`, 'valeur illisible, ignoree', 'valeur_bornee');
        continue;
      }
      const mm = arrondi(t * TWIPS_MM);
      const borne = Math.min(60, Math.max(5, mm));
      if (borne !== mm) rapport.ajouter(`marge ${cle}`, `${mm} mm ramenee a ${borne} mm (bornes 5 a 60 mm)`, 'valeur_bornee');
      section.marges[cle] = borne;
    }
    const dist = (attr: string, defaut: number) => {
      const t = twips(attrNoeud(pgMar, attr));
      return t !== null && t >= 0 ? Math.min(arrondi(t * TWIPS_MM), 100) : defaut;
    };
    section.distanceEnteteMm = dist('w:header', section.distanceEnteteMm);
    section.distancePiedMm = dist('w:footer', section.distancePiedMm);
  }
  section.margesMm = {
    gauche: section.marges.gauche ?? MARGE_DEFAUT_MM,
    droite: section.marges.droite ?? MARGE_DEFAUT_MM,
  };

  section.premierePageDistincte = premierEnfant(sp, 'w:titlePg') !== null;
  const lireRefs = (nom: string): RefsBande => {
    const sortie: RefsBande = {};
    for (const r of enfantsNommes(sp, nom)) {
      const type = attrNoeud(r, 'w:type') ?? 'default';
      const id = attrNoeud(r, 'r:id');
      if (!id) continue;
      if (type === 'default') sortie.defaut = sortie.defaut ?? id;
      else if (type === 'first') sortie.premiere = sortie.premiere ?? id;
      else if (type === 'even') sortie.paire = sortie.paire ?? id;
    }
    return sortie;
  };
  section.entetes = lireRefs('w:headerReference');
  section.pieds = lireRefs('w:footerReference');
  return section;
}
