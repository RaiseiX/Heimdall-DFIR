import path from 'path';
import crypto from 'crypto';
import { validerImage } from '../reportIdentite';
import { LOGOS_PAR_MODELE_MAX, QUOTA_MODELE } from '../reportTemplateAssets';
import { ArchiveDocx } from './archive';
import { Rapport } from './rapport';
import { Section, arrondi } from './page';
import { nettoyerTexte, texteDocument, tronquerChamps } from './texte';
import {
  Noeud, analyserXml, attrNoeud, descendants, enfantsNoeud, nomNoeud, racine, texteNoeud,
} from './xml';

export interface Logo { asset: string; x_mm: number; y_mm: number; largeur_mm: number }
export interface Image { octets: Buffer; mime: string }
export interface Zones { gauche?: string; centre?: string; droite?: string }
export interface BandeLue { zones: Zones; logos: Logo[]; hauteurLogosMm: number }

export const LOGOS_PAR_VARIANTE_MAX = 8;
const TEXTE_ZONE_MAX = 200;
const PROFONDEUR_CONTENEURS = 6;
const EMU_PAR_MM = 36000;
const ECART_LOGOS_MM = 2;
const LARGEUR_LOGO_DEFAUT_MM = 30;

export interface ContexteImages {
  archive: ArchiveDocx;
  images: Map<string, Image>;
  octetsTotal: { n: number };
  cache: Map<string, ImageChargee | null>;
}

export const IMAGES_PAR_BANDE_MAX = 64;

interface ImageChargee { sha: string; image: Image; largeurPx: number; hauteurPx: number }

interface Piece { texte?: string; tab?: true }
interface EntreeImage { rid: string; largeurMm: number | null; hauteurMm: number | null }
interface LigneImages { jc: string; images: EntreeImage[] }

export function lireRelations(arbre: Noeud[] | null): Map<string, { type: string; cible: string; externe: boolean }> {
  const sortie = new Map<string, { type: string; cible: string; externe: boolean }>();
  if (!arbre) return sortie;
  const r = racine(arbre, 'Relationships');
  if (!r) return sortie;
  for (const e of enfantsNoeud(r)) {
    if (nomNoeud(e) !== 'Relationship') continue;
    const id = attrNoeud(e, 'Id');
    const cible = attrNoeud(e, 'Target');
    if (!id || !cible || sortie.size >= 500) continue;
    sortie.set(id, { type: attrNoeud(e, 'Type') ?? '', cible, externe: attrNoeud(e, 'TargetMode') === 'External' });
  }
  return sortie;
}

export function resoudreCible(cible: string): string | null {
  if (cible.includes('\u0000') || cible.includes('\\') || cible.length > 200) return null;
  const abs = cible.startsWith('/') ? cible.slice(1) : path.posix.normalize(`word/${cible}`);
  if (abs.split('/').includes('..') || !abs.startsWith('word/')) return null;
  return abs;
}

function champDepuisInstruction(instr: string, rapport: Rapport): string {
  const mot = (instr.trim().split(/\s+/)[0] ?? '').toUpperCase();
  if (mot === 'PAGE') return '{{page}}';
  if (mot === 'NUMPAGES') return '{{pages}}';
  if (mot === 'DATE') return '{{date}}';
  rapport.ajouter('champ', `champ ${nettoyerTexte(mot || 'inconnu', 24)} non repris`, 'champ_non_repris');
  return '';
}

function jcDuParagraphe(p: Noeud): string {
  for (const e of enfantsNoeud(p)) {
    if (nomNoeud(e) !== 'w:pPr') continue;
    for (const f of enfantsNoeud(e)) if (nomNoeud(f) === 'w:jc') return (attrNoeud(f, 'w:val') ?? 'left').toLowerCase();
  }
  return 'left';
}

function mmDepuisStyleVml(style: string | undefined, propriete: 'width' | 'height'): number | null {
  if (!style) return null;
  const m = new RegExp(`(?:^|;)\\s*${propriete}\\s*:\\s*([0-9]{1,5}(?:\\.[0-9]{1,3})?)(pt|in|px|cm|mm)`).exec(style);
  if (!m) return null;
  const v = parseFloat(m[1]);
  const facteur = { pt: 25.4 / 72, in: 25.4, px: 25.4 / 96, cm: 10, mm: 1 }[m[2] as 'pt'];
  return v * facteur;
}

interface EtatChamp { instr: string; phase: 'instr' | 'resultat' }

class LecteurParagraphe {
  pieces: Piece[] = [];
  images: EntreeImage[] = [];
  private champs: EtatChamp[] = [];

  constructor(private rapport: Rapport) {}

  private enResultat(): boolean {
    return this.champs.some((c) => c.phase === 'resultat');
  }

  private texte(t: string): void {
    if (this.enResultat() || this.champs.length > 0) return;
    this.pieces.push({ texte: texteDocument(t) });
  }

  private champComplet(instr: string): void {
    if (this.champs.length > 0) return;
    const c = champDepuisInstruction(instr, this.rapport);
    if (c) this.pieces.push({ texte: c });
  }

  private dessin(run: Noeud): void {
    let largeur: number | null = null;
    let hauteur: number | null = null;
    let forme = false;
    let trouve = false;
    descendants([run], (n) => {
      const nom = nomNoeud(n);
      if (nom === 'wp:extent') {
        const cx = attrNoeud(n, 'cx');
        const cy = attrNoeud(n, 'cy');
        if (cx && /^\d{1,12}$/.test(cx)) largeur = parseInt(cx, 10) / EMU_PAR_MM;
        if (cy && /^\d{1,12}$/.test(cy)) hauteur = parseInt(cy, 10) / EMU_PAR_MM;
      } else if (nom === 'v:shape' || nom === 'v:rect' || nom === 'v:oval' || nom === 'v:roundrect') {
        const st = attrNoeud(n, 'style');
        largeur = mmDepuisStyleVml(st, 'width') ?? largeur;
        hauteur = mmDepuisStyleVml(st, 'height') ?? hauteur;
        if (nom !== 'v:shape') forme = true;
      } else if (nom === 'a:blip') {
        const rid = attrNoeud(n, 'r:embed');
        if (rid) { if (this.images.length <= IMAGES_PAR_BANDE_MAX) this.images.push({ rid, largeurMm: largeur, hauteurMm: hauteur }); trouve = true; }
      } else if (nom === 'v:imagedata') {
        const rid = attrNoeud(n, 'r:id');
        if (rid) { if (this.images.length <= IMAGES_PAR_BANDE_MAX) this.images.push({ rid, largeurMm: largeur, hauteurMm: hauteur }); trouve = true; }
      } else if (nom === 'wps:wsp' || nom === 'wpg:wgp' || nom === 'c:chart' || nom === 'dgm:relIds') {
        forme = true;
      }
    });
    if (!trouve || forme) this.rapport.ajouter('forme', 'forme, graphique ou dessin non repris', 'forme');
  }

  private run(r: Noeud): void {
    for (const e of enfantsNoeud(r)) {
      const nom = nomNoeud(e);
      if (nom === 'w:t') this.texte(texteNoeud(e));
      else if (nom === 'w:tab' || nom === 'w:ptab') { if (this.champs.length === 0) this.pieces.push({ tab: true }); }
      else if (nom === 'w:br' || nom === 'w:cr') { if (this.champs.length === 0) this.pieces.push({ texte: ' ' }); }
      else if (nom === 'w:fldChar') {
        const type = attrNoeud(e, 'w:fldCharType');
        if (type === 'begin') {
          if (this.champs.length < 8) this.champs.push({ instr: '', phase: 'instr' });
        } else if (type === 'separate') {
          const c = this.champs[this.champs.length - 1];
          if (c) c.phase = 'resultat';
        } else if (type === 'end') {
          const c = this.champs.pop();
          if (c) this.champComplet(c.instr);
        }
      } else if (nom === 'w:instrText') {
        const c = this.champs[this.champs.length - 1];
        if (c && c.phase === 'instr' && c.instr.length < 400) c.instr += texteNoeud(e);
      } else if (nom === 'w:drawing' || nom === 'w:pict' || nom === 'mc:AlternateContent' || nom === 'w:object') {
        this.dessin(e);
      }
    }
  }

  contenu(noeuds: Noeud[], profondeur: number): void {
    for (const n of noeuds) {
      const nom = nomNoeud(n);
      if (nom === 'w:r') this.run(n);
      else if (nom === 'w:fldSimple') {
        const instr = attrNoeud(n, 'w:instr') ?? '';
        if (this.champs.length === 0) this.champComplet(instr);
      } else if (profondeur < PROFONDEUR_CONTENEURS && (nom === 'w:hyperlink' || nom === 'w:ins' || nom === 'w:smartTag' || nom === 'w:sdt' || nom === 'w:sdtContent' || nom === 'w:customXml')) {
        this.contenu(enfantsNoeud(n), profondeur + 1);
      }
    }
  }
}

function paragraphes(racineBande: Noeud, rapport: Rapport): Noeud[] {
  const sortie: Noeud[] = [];
  const parcourir = (noeuds: Noeud[], profondeur: number) => {
    for (const n of noeuds) {
      const nom = nomNoeud(n);
      if (nom === 'w:p') { if (sortie.length < 50) sortie.push(n); }
      else if (nom === 'w:tbl') rapport.ajouter('tableau', 'tableau d\'en-tete ou de pied non repris', 'tableau');
      else if (profondeur < PROFONDEUR_CONTENEURS && (nom === 'w:sdt' || nom === 'w:sdtContent')) parcourir(enfantsNoeud(n), profondeur + 1);
    }
  };
  parcourir(enfantsNoeud(racineBande), 0);
  return sortie;
}

function decouper(pieces: Piece[]): string[] {
  const segments: string[] = [''];
  for (const p of pieces) {
    if (p.tab) segments.push('');
    else segments[segments.length - 1] += p.texte ?? '';
  }
  return segments.map((s) => s.replace(/\s+/g, ' ').trim());
}

function ajouterZone(zones: Zones, cle: keyof Zones, texte: string): void {
  if (!texte) return;
  zones[cle] = zones[cle] ? `${zones[cle]} ${texte}` : texte;
}

function placer(zones: Zones, segments: string[], jc: string, rapport: Rapport): void {
  const utiles = segments.length;
  if (utiles === 1) {
    const cle = jc === 'center' ? 'centre' : jc === 'right' || jc === 'end' ? 'droite' : 'gauche';
    ajouterZone(zones, cle, segments[0]);
    return;
  }
  if (utiles === 2) {
    ajouterZone(zones, 'gauche', segments[0]);
    ajouterZone(zones, 'droite', segments[1]);
    return;
  }
  ajouterZone(zones, 'gauche', segments[0]);
  ajouterZone(zones, 'centre', segments[1]);
  if (utiles > 3) rapport.ajouter('tabulations', 'plus de trois zones separees par des tabulations, regroupees a droite');
  ajouterZone(zones, 'droite', segments.slice(2).filter(Boolean).join(' '));
}

async function chargerImage(ctx: ContexteImages, rels: Map<string, { type: string; cible: string; externe: boolean }>, rid: string, rapport: Rapport): Promise<ImageChargee | null> {
  const rel = rels.get(rid);
  if (!rel || rel.externe || !/\/image$/.test(rel.type)) {
    rapport.ajouter('image', 'reference d\'image introuvable ou externe, non reprise', 'image_refusee');
    return null;
  }
  const nom = resoudreCible(rel.cible);
  if (!nom || !/^word\/media\/[^/]+$/.test(nom)) {
    rapport.ajouter('image', 'image hors du dossier media non reprise', 'image_refusee');
    return null;
  }
  if (ctx.cache.has(nom)) return ctx.cache.get(nom) ?? null;
  const charge = await lireImageArchive(ctx, nom, rapport);
  ctx.cache.set(nom, charge);
  return charge;
}

async function lireImageArchive(ctx: ContexteImages, nom: string, rapport: Rapport): Promise<ImageChargee | null> {
  const libelle = nettoyerTexte(nom.slice('word/media/'.length), 60);
  if (!ctx.archive.noms.has(nom)) {
    rapport.ajouter(`image ${libelle}`, 'fichier image absent de l\'archive', 'image_refusee');
    return null;
  }
  const octets = await ctx.archive.lireMedia(nom);
  if (!octets) {
    rapport.ajouter(`image ${libelle}`, 'image trop lourde (2 Mo au plus), non reprise', 'image_refusee');
    return null;
  }
  const v = validerImage(octets);
  if (!v.ok) {
    rapport.ajouter(`image ${libelle}`, v.raison === 'type_refuse' ? 'type refuse, PNG ou JPEG attendu' : v.raison === 'trop_grande' ? 'image trop grande en pixels' : 'image illisible', 'image_refusee');
    return null;
  }
  const sha = crypto.createHash('sha256').update(octets).digest('hex');
  return { sha, image: { octets, mime: v.type }, largeurPx: v.largeur, hauteurPx: v.hauteur };
}

export async function lireBande(
  octets: Buffer,
  relsOctets: Buffer | null,
  nature: 'entete' | 'pied',
  section: Section,
  ctx: ContexteImages,
  rapport: Rapport,
): Promise<BandeLue> {
  const arbre = analyserXml(octets);
  const rels = lireRelations(relsOctets ? analyserXml(relsOctets) : null);
  const racineBande = racine(arbre, nature === 'entete' ? 'w:hdr' : 'w:ftr');
  const sortie: BandeLue = { zones: {}, logos: [], hauteurLogosMm: 0 };
  if (!racineBande) return sortie;

  const lignes: LigneImages[] = [];
  for (const p of paragraphes(racineBande, rapport)) {
    const lecteur = new LecteurParagraphe(rapport);
    lecteur.contenu(enfantsNoeud(p), 0);
    placer(sortie.zones, decouper(lecteur.pieces), jcDuParagraphe(p), rapport);
    if (lecteur.images.length) lignes.push({ jc: jcDuParagraphe(p), images: lecteur.images });
  }

  for (const cle of ['gauche', 'centre', 'droite'] as const) {
    const z = sortie.zones[cle];
    if (z === undefined) continue;
    const { texte, tronque } = tronquerChamps(z, TEXTE_ZONE_MAX);
    if (tronque) rapport.ajouter(nature === 'entete' ? 'en-tete' : 'pied', `texte de la zone ${cle} tronque a ${TEXTE_ZONE_MAX} caracteres`, 'valeur_bornee');
    if (texte) sortie.zones[cle] = texte;
    else delete sortie.zones[cle];
  }

  const vus = new Set<string>();
  const rangees: Array<{ jc: string; elements: Array<{ sha: string; l: number; h: number }> }> = [];
  let references = 0;
  let plafonne = false;
  for (const ligne of lignes) {
    const rangee: { jc: string; elements: Array<{ sha: string; l: number; h: number }> } = { jc: ligne.jc, elements: [] };
    for (const entree of ligne.images) {
      references += 1;
      if (references > IMAGES_PAR_BANDE_MAX) {
        if (!plafonne) {
          plafonne = true;
          rapport.ajouter('image', `plus de ${IMAGES_PAR_BANDE_MAX} references d'image dans ${nature === 'entete' ? 'un en-tete' : 'un pied'}, les suivantes ne sont pas reprises`, 'image_refusee');
        }
        continue;
      }
      const img = await chargerImage(ctx, rels, entree.rid, rapport);
      if (!img || vus.has(img.sha)) continue;
      if (vus.size >= LOGOS_PAR_VARIANTE_MAX) {
        rapport.ajouter('image', `plus de ${LOGOS_PAR_VARIANTE_MAX} logos par page, les suivants ne sont pas repris`, 'image_refusee');
        continue;
      }
      if (!ctx.images.has(img.sha)) {
        if (ctx.images.size >= LOGOS_PAR_MODELE_MAX || ctx.octetsTotal.n + img.image.octets.length > QUOTA_MODELE) {
          rapport.ajouter('image', 'quota de logos du modele atteint, image non reprise', 'image_refusee');
          continue;
        }
        ctx.images.set(img.sha, img.image);
        ctx.octetsTotal.n += img.image.octets.length;
      }
      vus.add(img.sha);
      let l = entree.largeurMm && entree.largeurMm > 0 ? entree.largeurMm : LARGEUR_LOGO_DEFAUT_MM;
      let h = entree.hauteurMm && entree.hauteurMm > 0 ? entree.hauteurMm : (l * img.hauteurPx) / Math.max(1, img.largeurPx);
      const maxL = Math.max(1, section.largeurMm - section.margesMm.gauche - section.margesMm.droite);
      if (l > maxL) { h = (h * maxL) / l; l = maxL; }
      rangee.elements.push({ sha: img.sha, l: Math.max(1, Math.min(300, l)), h: Math.max(1, h) });
    }
    if (rangee.elements.length) rangees.push(rangee);
  }

  const hauteurTotale = rangees.reduce((s, r) => s + Math.max(...r.elements.map((e) => e.h)) + ECART_LOGOS_MM, 0);
  let y = nature === 'entete' ? section.distanceEnteteMm : section.hauteurMm - section.distancePiedMm - hauteurTotale + ECART_LOGOS_MM;
  for (const r of rangees) {
    const total = r.elements.reduce((s, e) => s + e.l, 0) + ECART_LOGOS_MM * (r.elements.length - 1);
    let x = r.jc === 'center' ? (section.largeurMm - total) / 2
      : r.jc === 'right' || r.jc === 'end' ? section.largeurMm - section.margesMm.droite - total
        : section.margesMm.gauche;
    for (const e of r.elements) {
      sortie.logos.push({
        asset: e.sha,
        x_mm: arrondi(Math.max(0, Math.min(300, x))),
        y_mm: arrondi(Math.max(0, Math.min(400, y))),
        largeur_mm: arrondi(e.l),
      });
      x += e.l + ECART_LOGOS_MM;
    }
    y += Math.max(...r.elements.map((e) => e.h)) + ECART_LOGOS_MM;
  }
  sortie.hauteurLogosMm = arrondi(hauteurTotale);
  return sortie;
}
