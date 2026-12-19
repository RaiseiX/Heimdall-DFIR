import zlib from 'zlib';
import crypto from 'crypto';
import { remplirChamps, ContexteChamps } from './reportChamps';
import { Geometrie, mmVersPt } from './reportGeometrie';
import { POLICES, enregistrerPolices, nomPdf } from './reportFonts';

const { nettoyerTexteUnicode } = require('./reportTexte');

export type Variante = 'garde' | 'corps' | 'annexes';
export type ContexteBase = Omit<ContexteChamps, 'page' | 'pages'>;

export interface OptionsChrome {
  annexesDes?: number;
  empreinte: string | null;
  police?: string;
  policeGrasse?: string;
  images?: Map<string, Buffer>;
}

export interface LogoIgnore { asset: string; raison: 'absent' | 'type_refuse' | 'trop_grande' | 'illisible' | 'trop_de_logos' | 'fond_illisible' }

export const LOGOS_MAX = 8;
export const DESSINS_MAX = 64;

export interface Filigrane { texte_brouillon?: unknown; opacite?: unknown }

const ENCRE = '#16181D';
const DISCRET = '#5B6577';
const BLANC = '#FFFFFF';
const FILET = '#D7DCE4';
const FILIGRANE_DEFAUT = { texte: 'BROUILLON', opacite: 0.12 };
const RE_COULEUR = /^#[0-9a-fA-F]{6}$/;

const objet = (v: unknown): Record<string, any> | null =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, any>) : null;

export function typeImage(octets: Buffer): 'image/png' | 'image/jpeg' | null {
  if (!Buffer.isBuffer(octets)) return null;
  const png = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  if (octets.length >= png.length && png.every((o, i) => octets[i] === o)) return 'image/png';
  if (octets.length >= 3 && octets[0] === 0xff && octets[1] === 0xd8 && octets[2] === 0xff) return 'image/jpeg';
  return null;
}

export const COTE_MAX = 4000;
export const ANNEXE_MAX = 16 * 1024;
export const ANNEXES_TOTAL_MAX = 64 * 1024;
export const PIXELS_MAX = 4_000_000;

export interface LimitesImage { cote: number; pixels: number }
export const LIMITES_LOGO: LimitesImage = Object.freeze({ cote: COTE_MAX, pixels: PIXELS_MAX });
export const LIMITES_CAPTURE: LimitesImage = Object.freeze({ cote: 8192, pixels: 12_000_000 });

export type ImageValidee =
  | { ok: true; type: 'image/png' | 'image/jpeg'; largeur: number; hauteur: number }
  | { ok: false; raison: 'type_refuse' | 'illisible' | 'trop_grande' };

const OCTETS_PAR_PIXEL: Record<number, number> = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 };
const MARQUEURS_SOF = [0xffc0, 0xffc1, 0xffc2, 0xffc3, 0xffc5, 0xffc6, 0xffc7, 0xffc8, 0xffc9, 0xffca, 0xffcb, 0xffcc, 0xffcd, 0xffce, 0xffcf];

const TABLE_CRC = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

function crc32(octets: Buffer, debut: number, fin: number): number {
  let c = 0xffffffff;
  for (let i = debut; i < fin; i++) c = TABLE_CRC[(c ^ octets[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

const refus = (raison: 'type_refuse' | 'illisible' | 'trop_grande'): ImageValidee => ({ ok: false, raison });

function horsPlafond(largeur: number, hauteur: number, limites: LimitesImage): boolean {
  return largeur > limites.cote || hauteur > limites.cote || largeur * hauteur > limites.pixels;
}

function validerPng(o: Buffer, limites: LimitesImage): ImageValidee {
  let pos = 8;
  let entete: { largeur: number; hauteur: number; couleur: number } | null = null;
  let palette = 0;
  let transparence = false;
  let annexes = 0;
  let finIdat = false;
  const idat: Buffer[] = [];
  while (true) {
    if (pos + 12 > o.length) return refus('illisible');
    const longueur = o.readUInt32BE(pos);
    if (longueur > o.length - pos - 12) return refus('illisible');
    const type = o.toString('latin1', pos + 4, pos + 8);
    const donnees = o.subarray(pos + 8, pos + 8 + longueur);
    if (crc32(o, pos + 4, pos + 8 + longueur) !== o.readUInt32BE(pos + 8 + longueur)) return refus('illisible');
    pos += 12 + longueur;
    if (!entete) {
      if (type !== 'IHDR' || longueur !== 13) return refus('illisible');
      const largeur = donnees.readUInt32BE(0);
      const hauteur = donnees.readUInt32BE(4);
      const [profondeur, couleur, compression, filtrage, entrelace] = [donnees[8], donnees[9], donnees[10], donnees[11], donnees[12]];
      if (!largeur || !hauteur || compression !== 0 || filtrage !== 0) return refus('illisible');
      if (profondeur !== 8 || entrelace !== 0 || !(couleur in OCTETS_PAR_PIXEL)) return refus('type_refuse');
      if (horsPlafond(largeur, hauteur, limites)) return refus('trop_grande');
      entete = { largeur, hauteur, couleur };
      continue;
    }
    if (type === 'IHDR') return refus('illisible');
    if (type === 'PLTE') {
      if (palette || idat.length || entete.couleur !== 3 || longueur < 3 || longueur > 768 || longueur % 3 !== 0) return refus('illisible');
      palette = longueur / 3;
      continue;
    }
    if (type === 'tRNS') {
      if (transparence || idat.length) return refus('illisible');
      const permis = entete.couleur === 0 ? longueur === 2 : entete.couleur === 2 ? longueur === 6 : entete.couleur === 3 ? palette > 0 && longueur <= palette : false;
      if (!permis) return refus('illisible');
      transparence = true;
      continue;
    }
    if (type === 'IDAT') {
      if (finIdat) return refus('illisible');
      idat.push(donnees);
      continue;
    }
    if (idat.length) finIdat = true;
    if (type === 'IEND') {
      if (pos !== o.length) return refus('illisible');
      break;
    }
    const annexe = type.charCodeAt(0) >= 0x61 && type.charCodeAt(0) <= 0x7a;
    if (!annexe || longueur > ANNEXE_MAX) return refus('illisible');
    annexes += longueur;
    if (annexes > ANNEXES_TOTAL_MAX) return refus('illisible');
  }
  if (!idat.length || (entete.couleur === 3 && !palette)) return refus('illisible');
  const largeurLigne = 1 + entete.largeur * OCTETS_PAR_PIXEL[entete.couleur];
  const attendu = largeurLigne * entete.hauteur;
  let brut: Buffer;
  try {
    brut = zlib.inflateSync(Buffer.concat(idat), { maxOutputLength: attendu + 1 });
  } catch {
    return refus('illisible');
  }
  if (brut.length !== attendu) return refus('illisible');
  for (let i = 0; i < attendu; i += largeurLigne) if (brut[i] > 4) return refus('illisible');
  return { ok: true, type: 'image/png', largeur: entete.largeur, hauteur: entete.hauteur };
}

const SOF_ACCEPTES = [0xc0, 0xc1, 0xc2];

function validerJpeg(o: Buffer, limites: LimitesImage): ImageValidee {
  let pos = 2;
  let dims: { largeur: number; hauteur: number } | null = null;
  let balayage = false;
  while (true) {
    if (pos + 2 > o.length || o[pos] !== 0xff) return refus('illisible');
    const m = o[pos + 1];
    if (m === 0xff) { pos += 1; continue; }
    if (m === 0xd9) {
      if (!dims || !balayage || pos + 2 !== o.length) return refus('illisible');
      return { ok: true, type: 'image/jpeg', ...dims };
    }
    if (m < 0xc0 || m === 0xd8 || (m >= 0xd0 && m <= 0xd7)) return refus('illisible');
    if (pos + 4 > o.length) return refus('illisible');
    const longueur = o.readUInt16BE(pos + 2);
    if (longueur < 2 || pos + 2 + longueur > o.length) return refus('illisible');
    if (MARQUEURS_SOF.includes(0xff00 | m)) {
      if (dims || balayage) return refus('illisible');
      if (!SOF_ACCEPTES.includes(m)) return refus('type_refuse');
      if (longueur < 8) return refus('illisible');
      const precision = o[pos + 4];
      const hauteur = o.readUInt16BE(pos + 5);
      const largeur = o.readUInt16BE(pos + 7);
      const composantes = o[pos + 9];
      if (precision !== 8 || ![1, 3, 4].includes(composantes)) return refus('type_refuse');
      if (!largeur || !hauteur) return refus('illisible');
      if (horsPlafond(largeur, hauteur, limites)) return refus('trop_grande');
      dims = { largeur, hauteur };
    }
    pos += 2 + longueur;
    if (m === 0xda) {
      if (!dims) return refus('illisible');
      balayage = true;
      while (pos < o.length) {
        if (o[pos] !== 0xff) { pos += 1; continue; }
        const suivant = o[pos + 1];
        if (suivant === 0x00 || (suivant >= 0xd0 && suivant <= 0xd7)) { pos += 2; continue; }
        if (suivant === 0xff) { pos += 1; continue; }
        break;
      }
    }
  }
}

export function validerImage(octets: Buffer, limites: LimitesImage = LIMITES_LOGO): ImageValidee {
  const type = typeImage(octets);
  if (type === 'image/png') return validerPng(octets, limites);
  if (type === 'image/jpeg') return validerJpeg(octets, limites);
  return refus('type_refuse');
}

interface ImagePreparee { validation: ImageValidee; image: any }
interface ContexteImages { empreintes: WeakMap<Buffer, string>; images: Map<string, ImagePreparee>; dessins: number; depasses: Set<string> }

const contextes = new WeakMap<object, ContexteImages>();

function contexteImages(doc: any): ContexteImages {
  let c = contextes.get(doc);
  if (!c) {
    c = { empreintes: new WeakMap(), images: new Map(), dessins: 0, depasses: new Set() };
    contextes.set(doc, c);
  }
  return c;
}

function preparerImage(doc: any, octets: Buffer): ImagePreparee {
  const c = contexteImages(doc);
  let empreinte = c.empreintes.get(octets);
  if (!empreinte) {
    empreinte = crypto.createHash('sha256').update(octets).digest('hex');
    c.empreintes.set(octets, empreinte);
  }
  let prete = c.images.get(empreinte);
  if (!prete) {
    const validation = validerImage(octets);
    let image: any = null;
    let final: ImageValidee = validation;
    if (validation.ok) {
      try {
        image = doc.openImage(octets);
      } catch {
        final = { ok: false, raison: 'illisible' };
      }
    }
    prete = { validation: final, image };
    c.images.set(empreinte, prete);
  }
  return prete;
}

function reserverDessin(doc: any, asset: string | null): boolean {
  const c = contexteImages(doc);
  if (c.dessins >= DESSINS_MAX) {
    if (asset) c.depasses.add(asset);
    return false;
  }
  c.dessins += 1;
  return true;
}

export function varianteDePage(index: number, { annexesDes }: { annexesDes?: number }): Variante {
  if (index === 0) return 'garde';
  if (typeof annexesDes === 'number' && index >= annexesDes) return 'annexes';
  return 'corps';
}

function luminance(hex: string): number {
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
    .map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

export function couleurTexteSur(fond: string | null): string {
  if (!fond || !RE_COULEUR.test(fond)) return DISCRET;
  return 1.05 / (luminance(fond) + 0.05) >= 4.5 ? BLANC : ENCRE;
}

export function couleurDeFond(fond: unknown): string | null {
  const f = objet(fond);
  if (!f) return null;
  if (f.type === 'couleur' && typeof f.couleur === 'string' && RE_COULEUR.test(f.couleur)) return f.couleur;
  if (f.type === 'degrade' && typeof f.de === 'string' && RE_COULEUR.test(f.de)) return f.de;
  return null;
}

function bandeDe(identite: Record<string, any> | null, variante: Variante, position: 'entete' | 'pied'): Record<string, any> | null {
  const pages = objet(identite?.pages);
  const propre = objet(objet(pages?.[variante])?.[position]);
  if (propre || variante !== 'annexes') return propre;
  return objet(objet(pages?.corps)?.[position]);
}

export function dessinerImageCadree(doc: any, octets: Buffer | undefined, x: number, y: number, l: number, h: number, ajustement: unknown, asset: string | null = null): boolean {
  if (!octets) return false;
  const prete = preparerImage(doc, octets);
  if (!prete.validation.ok || !prete.image) return false;
  if (!reserverDessin(doc, asset)) return false;
  doc.save();
  try {
    doc.rect(x, y, l, h).clip();
    doc.image(prete.image, x, y, ajustement === 'contenir' ? { fit: [l, h], align: 'center', valign: 'center' } : { cover: [l, h], align: 'center', valign: 'center' });
    return true;
  } catch {
    return false;
  } finally {
    doc.restore();
  }
}

function policeDeBande(doc: any, cle: unknown, repli: string): string {
  if (typeof cle !== 'string' || !Object.prototype.hasOwnProperty.call(POLICES, cle)) return repli;
  try {
    enregistrerPolices(doc, [cle]);
    return nomPdf(cle, 'normal');
  } catch {
    return repli;
  }
}

export function dessinerBande(doc: any, bande: Record<string, any>, position: 'entete' | 'pied', ctx: ContexteChamps, geo: Geometrie, opts: OptionsChrome, tailleDefaut = 8) {
  const h = typeof bande.hauteur_mm === 'number' && Number.isFinite(bande.hauteur_mm) ? mmVersPt(Math.min(Math.max(bande.hauteur_mm, 0), 80)) : 0;
  if (!h) return;
  const y = position === 'entete' ? 0 : geo.PH - h;
  const fond = couleurDeFond(bande.fond);
  if (fond) doc.save().rect(0, y, geo.PW, h).fillColor(fond).fill().restore();
  const f = objet(bande.fond);
  if (f?.type === 'image' && typeof f.asset === 'string') dessinerImageCadree(doc, opts.images?.get(f.asset), 0, y, geo.PW, h, f.ajustement, f.asset);
  const filet = typeof bande.filet_pt === 'number' && Number.isFinite(bande.filet_pt) ? Math.min(Math.max(bande.filet_pt, 0), 3) : 0;
  if (filet > 0) {
    const yf = position === 'entete' ? h : y;
    doc.save().moveTo(0, yf).lineTo(geo.PW, yf).lineWidth(filet).strokeColor(FILET).stroke().restore();
  }
  const texte = objet(bande.texte) || {};
  const zones = objet(bande.zones) || {};
  const largeur = geo.CW / 3;
  const taille = typeof texte.taille_pt === 'number' && texte.taille_pt >= 6 && texte.taille_pt <= 14 ? texte.taille_pt : tailleDefaut;
  const couleur = typeof texte.couleur === 'string' && RE_COULEUR.test(texte.couleur) ? texte.couleur : couleurTexteSur(fond);
  const police = policeDeBande(doc, texte.police, opts.police || 'Helvetica');
  const ty = y + (h - taille) / 2;
  const placements: Array<[string, number, 'left' | 'center' | 'right']> = [
    ['gauche', geo.ML, 'left'], ['centre', geo.ML + largeur, 'center'], ['droite', geo.ML + 2 * largeur, 'right'],
  ];
  doc.save();
  doc.fillColor(couleur).font(police).fontSize(taille);
  for (const [cle, x, align] of placements) {
    if (typeof zones[cle] !== 'string' || !zones[cle]) continue;
    doc.text(remplirChamps(zones[cle], ctx), x, ty, { width: largeur, align, lineBreak: false, ellipsis: true, height: taille * 1.4 });
  }
  doc.restore();
}

const nombreBorne = (v: unknown, min: number, max: number): number | null =>
  typeof v === 'number' && Number.isFinite(v) && v >= min && v <= max ? v : null;

export function dessinerLogos(doc: any, logos: unknown, geo: Geometrie, images: Map<string, Buffer>): { ignores: LogoIgnore[] } {
  const ignores: LogoIgnore[] = [];
  let dessines = 0;
  for (const l of Array.isArray(logos) ? logos : []) {
    const logo = objet(l);
    if (!logo || typeof logo.asset !== 'string') continue;
    if (dessines >= LOGOS_MAX) { ignores.push({ asset: logo.asset, raison: 'trop_de_logos' }); continue; }
    const octets = images.get(logo.asset);
    if (!octets) { ignores.push({ asset: logo.asset, raison: 'absent' }); continue; }
    const prete = preparerImage(doc, octets);
    if (!prete.validation.ok) { ignores.push({ asset: logo.asset, raison: prete.validation.raison }); continue; }
    const largeur = Math.min(mmVersPt(nombreBorne(logo.largeur_mm, 1, 300) ?? 30), geo.PW);
    const x = Math.min(mmVersPt(nombreBorne(logo.x_mm, 0, 300) ?? 0), geo.PW - largeur);
    const y = Math.min(mmVersPt(nombreBorne(logo.y_mm, 0, 400) ?? 0), geo.PH - 1);
    if (!reserverDessin(doc, null)) { ignores.push({ asset: logo.asset, raison: 'trop_de_logos' }); continue; }
    try {
      doc.image(prete.image, x, y, { width: largeur });
      dessines += 1;
    } catch {
      ignores.push({ asset: logo.asset, raison: 'illisible' });
    }
  }
  return { ignores };
}

function logosDe(identite: Record<string, any> | null, variante: Variante): unknown[] {
  const pages = objet(identite?.pages);
  const propres = objet(pages?.[variante])?.logos;
  if (Array.isArray(propres) && propres.length) return propres;
  if (variante !== 'annexes') return [];
  const corps = objet(pages?.corps)?.logos;
  return Array.isArray(corps) ? corps : [];
}

export function dessinerChrome(doc: any, contenu: unknown, base: ContexteBase, geo: Geometrie, opts: OptionsChrome): { ignores: LogoIgnore[] } {
  const identite = objet(objet(contenu)?.identite);
  const ignores: LogoIgnore[] = [];
  const vus = new Set<string>();
  const range = doc.bufferedPageRange();
  const total = range.count;
  for (let i = 0; i < total; i++) {
    doc.switchToPage(range.start + i);
    const variante = varianteDePage(i, { annexesDes: opts.annexesDes });
    const ctx: ContexteChamps = { ...base, page: String(i + 1), pages: String(total) } as ContexteChamps;
    for (const position of ['entete', 'pied'] as const) {
      const bande = bandeDe(identite, variante, position);
      if (bande) dessinerBande(doc, bande, position, ctx, geo, opts);
    }
    if (variante !== 'garde') {
      for (const ig of dessinerLogos(doc, logosDe(identite, variante), geo, opts.images || new Map()).ignores) {
        const cle = `${ig.asset}:${ig.raison}`;
        if (vus.has(cle)) continue;
        vus.add(cle);
        ignores.push(ig);
      }
    }
    if (opts.empreinte && variante !== 'garde') {
      const pied = bandeDe(identite, variante, 'pied');
      const hPied = pied && typeof pied.hauteur_mm === 'number' && Number.isFinite(pied.hauteur_mm) ? mmVersPt(Math.min(Math.max(pied.hauteur_mm, 0), 80)) : 0;
      const y = hPied ? geo.PH - hPied - 10 : geo.PH - 14;
      doc.save().fillColor(DISCRET).font('Courier').fontSize(6.5)
        .text(nettoyerTexteUnicode(opts.empreinte), geo.ML, y, { width: geo.CW, align: 'center', lineBreak: false, height: 9 })
        .restore();
    }
  }
  for (const asset of contexteImages(doc).depasses) {
    const cle = `${asset}:trop_de_logos`;
    if (vus.has(cle)) continue;
    vus.add(cle);
    ignores.push({ asset, raison: 'trop_de_logos' });
  }
  return { ignores };
}

export function dessinerFiligrane(doc: any, filigrane: Filigrane | null, geo: Geometrie, { police = 'Helvetica-Bold' }: { police?: string } = {}) {
  const f = objet(filigrane) || {};
  const texte = typeof f.texte_brouillon === 'string' && f.texte_brouillon.trim() ? nettoyerTexteUnicode(Array.from(f.texte_brouillon).slice(0, 40).join('')) : FILIGRANE_DEFAUT.texte;
  const opacite = typeof f.opacite === 'number' && Number.isFinite(f.opacite) && f.opacite > 0 && f.opacite <= 1 ? f.opacite : FILIGRANE_DEFAUT.opacite;
  const range = doc.bufferedPageRange();
  for (let i = range.start; i < range.start + range.count; i++) {
    doc.switchToPage(i);
    const cx = geo.PW / 2;
    const cy = geo.PH / 2;
    doc.save();
    doc.rotate(-30, { origin: [cx, cy] });
    doc.font(police).fontSize(64);
    const taille = Math.max(12, Math.min(64, (64 * geo.PW * 0.85) / Math.max(1, doc.widthOfString(texte))));
    doc.fontSize(taille).fillColor('#1F3A5F').fillOpacity(opacite);
    const largeur = doc.widthOfString(texte) + 2;
    doc.text(texte, cx - largeur / 2, cy - taille / 2, { width: largeur, lineBreak: false });
    doc.restore();
  }
}

export function dessinerMarqueApercu(doc: any, geo: Geometrie) {
  const range = doc.bufferedPageRange();
  for (let i = range.start; i < range.start + range.count; i++) {
    doc.switchToPage(i);
    doc.save();
    doc.fillOpacity(1).fillColor('#B42318').font('Helvetica-Bold').fontSize(7)
      .text('APERÇU · DOCUMENT FICTIF', geo.ML, 8, { width: geo.CW, align: 'center', lineBreak: false, height: 10 });
    doc.restore();
  }
  dessinerFiligrane(doc, { texte_brouillon: 'APERÇU', opacite: FILIGRANE_DEFAUT.opacite }, geo);
}
