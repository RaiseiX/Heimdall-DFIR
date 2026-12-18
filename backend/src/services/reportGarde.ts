import { remplirChamps, ContexteChamps } from './reportChamps';
import { Geometrie, mmVersPt } from './reportGeometrie';
import { couleurDeFond, couleurTexteSur, dessinerBande, dessinerImageCadree, dessinerLogos, LogoIgnore } from './reportIdentite';

const { nettoyerTexteUnicode } = require('./reportTexte');

export type { LogoIgnore };
export interface OptionsGarde {
  images: Map<string, Buffer>;
  infos: Array<[string, string]>;
  titreAffaire: string;
  police?: string;
  policeGrasse?: string;
}

const ENCRE = '#16181D';
const DISCRET = '#5B6577';
const FILET = '#D7DCE4';
const RE_COULEUR = /^#[0-9a-fA-F]{6}$/;
const TEXTE_MAX = 300;

const borne = (t: string): string => {
  const points = Array.from(t);
  return points.length > TEXTE_MAX ? points.slice(0, TEXTE_MAX - 1).join('') + '…' : t;
};

const objet = (v: unknown): Record<string, any> | null =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, any>) : null;

const nombre = (v: unknown, min: number, max: number): number | null =>
  typeof v === 'number' && Number.isFinite(v) && v >= min && v <= max ? v : null;

export function dessinerGarde(doc: any, contenu: unknown, ctx: ContexteChamps, geo: Geometrie, opts: OptionsGarde): { ignores: LogoIgnore[] } {
  const c = objet(contenu);
  const garde = objet(objet(objet(c?.identite)?.pages)?.garde) || {};
  const textes = objet(garde.garde) || {};
  const accent = typeof c?.style?.accent === 'string' && RE_COULEUR.test(c.style.accent) ? c.style.accent : '#1F3A5F';
  const normal = opts.police || 'Helvetica';
  const gras = opts.policeGrasse || 'Helvetica-Bold';
  const ignores: LogoIgnore[] = [];

  doc.addPage();

  const fondPage = objet(textes.fond);
  const couleurPage = fondPage?.type === 'couleur' ? couleurDeFond(fondPage) : null;
  if (couleurPage) doc.save().rect(0, 0, geo.PW, geo.PH).fillColor(couleurPage).fill().restore();
  if (fondPage?.type === 'image' && typeof fondPage.asset === 'string') {
    if (!dessinerImageCadree(doc, opts.images.get(fondPage.asset), 0, 0, geo.PW, geo.PH, fondPage.ajustement, fondPage.asset)) {
      ignores.push({ asset: fondPage.asset, raison: 'fond_illisible' });
    }
  }
  const surFond = couleurPage ? couleurTexteSur(couleurPage) : null;
  const encre = surFond || ENCRE;
  const discret = surFond || DISCRET;
  const accentTexte = surFond || accent;

  const bande = objet(garde.entete);
  const hBande = bande ? mmVersPt(nombre(bande.hauteur_mm, 0, 80) ?? 0) : 0;
  if (bande) dessinerBande(doc, bande, 'entete', ctx, geo, { empreinte: null, police: normal, images: opts.images }, 9);

  ignores.push(...dessinerLogos(doc, garde.logos, geo, opts.images).ignores);

  const titre = typeof textes.titre === 'string' && textes.titre.trim() ? borne(remplirChamps(textes.titre, ctx)) : 'Rapport';
  const sousTitre = typeof textes.sous_titre === 'string' && textes.sous_titre.trim()
    ? borne(remplirChamps(textes.sous_titre, ctx))
    : borne(nettoyerTexteUnicode(opts.titreAffaire || ''));

  let y = Math.max(hBande + 48, geo.PH * 0.3);
  doc.font(gras).fontSize(28).fillColor(encre).text(titre, geo.ML, y, { width: geo.CW, height: 140, ellipsis: true });
  y = doc.y + 8;
  if (sousTitre) {
    doc.font(normal).fontSize(15).fillColor(accentTexte).text(sousTitre, geo.ML, y, { width: geo.CW, height: 60, ellipsis: true });
    y = doc.y;
  }

  if (opts.infos.length && textes.bloc_affaire !== false) {
    y += 28;
    doc.moveTo(geo.ML, y).lineTo(geo.PW - geo.MR, y).lineWidth(0.6).strokeColor(FILET).stroke();
    y += 14;
    for (const [libelle, valeur] of opts.infos.slice(0, 12)) {
      if (y > geo.PH - 80) break;
      doc.font(normal).fontSize(10).fillColor(discret).text(borne(nettoyerTexteUnicode(libelle)), geo.ML, y, { width: 110, lineBreak: false, height: 14, ellipsis: true });
      doc.fillColor(encre).text(borne(nettoyerTexteUnicode(valeur)), geo.ML + 124, y, { width: geo.CW - 124, height: 42, ellipsis: true });
      y = Math.max(doc.y, y + 14) + 4;
    }
  }

  return { ignores };
}
