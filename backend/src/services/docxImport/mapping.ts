import { FORMAT_MODELE, SECTIONS_DONNEES, VERSION_MODELE } from '../reportTemplates';
import { ArchiveDocx } from './archive';
import { BandeLue, ContexteImages, Image, Logo, lireBande, lireRelations, resoudreCible } from './bande';
import { ErreurDocx } from './erreurs';
import { Section, arrondi, dernierSectPr, lireSection } from './page';
import { EntreeRapport, Rapport } from './rapport';
import { lireStyles, lireTheme, resoudrePolice, ProprietesStyle } from './styles';
import { analyserXml, verifierSansDtd } from './xml';

export interface ResultatAnalyse {
  contenu: any;
  rapport: EntreeRapport[];
  logos: Map<string, Image>;
  entrees: number;
  categories: Record<string, number>;
}

const HAUTEUR_DEFAUT = { entete: 15, pied: 12 };
const HAUTEUR_MAX = 80;
const RE_BANDE = /^word\/(?:header|footer)\d{0,4}\.xml$/;

async function lirePartie(archive: ArchiveDocx, nom: string): Promise<Buffer | null> {
  return archive.noms.has(nom) ? archive.lire(nom) : null;
}

function bornerTaille(demiPoints: number, min: number, max: number, role: string, rapport: Rapport): number {
  const pt = demiPoints / 2;
  const borne = Math.min(max, Math.max(min, pt));
  if (borne !== pt) rapport.ajouter(`taille ${role}`, `taille ${pt} pt ramenee a ${borne} pt (bornes ${min} a ${max} pt)`, 'valeur_bornee');
  return arrondi(borne);
}

function construireStyle(styles: ReturnType<typeof lireStyles>, section: Section, rapport: Rapport): Record<string, any> {
  const style: Record<string, any> = {};
  const page: Record<string, any> = {};
  if (section.format) page.format = section.format;
  if (Object.keys(section.marges).length) page.marges_mm = { ...section.marges };
  if (Object.keys(page).length) style.page = page;

  const polices: Record<string, string> = {};
  const normal = styles.normal;
  const nomCorps = normal?.police ?? styles.defauts.police;
  const corps = resoudrePolice(nomCorps, 'du corps', rapport);
  if (corps) polices.corps = corps;
  const titresProps = styles.titres;
  const titres = titresProps.map((t) => resoudrePolice(t?.police ?? null, 'des titres', rapport)).find((c) => c);
  if (titres) polices.titres = titres;
  if (Object.keys(polices).length) style.polices = polices;

  const c: Record<string, any> = {};
  const taille = normal?.tailleDemiPoints ?? styles.defauts.tailleDemiPoints;
  if (taille !== null && taille !== undefined) c.taille_pt = bornerTaille(taille, 6, 24, 'du corps', rapport);
  const couleur = normal?.couleur ?? styles.defauts.couleur;
  if (couleur) c.couleur = couleur;
  if (Object.keys(c).length) style.corps = c;
  if (normal?.gras) rapport.ajouter('style Normal', 'texte courant en gras non repris', 'style_non_repris');

  const h: Record<string, any> = {};
  titresProps.forEach((p: ProprietesStyle | null, i) => {
    if (!p) return;
    const o: Record<string, any> = {};
    if (p.tailleDemiPoints !== null) o.taille_pt = bornerTaille(p.tailleDemiPoints, 8, 48, `du titre ${i + 1}`, rapport);
    if (p.couleur) o.couleur = p.couleur;
    if (p.gras !== null) o.graisse = p.gras ? 'grasse' : 'normale';
    if (Object.keys(o).length) h[`h${i + 1}`] = o;
  });
  if (Object.keys(h).length) style.titres = h;
  if (styles.autres > 0) rapport.ajouter('styles', `${styles.autres} autres styles non repris`, 'style_non_repris');
  return style;
}

interface BandeAssemblee { entete: BandeLue | null; pied: BandeLue | null }

function bande(l: BandeLue | null, nature: 'entete' | 'pied'): Record<string, any> | null {
  if (!l) return null;
  const aTexte = Object.keys(l.zones).length > 0;
  if (!aTexte && l.logos.length === 0) return null;
  const hauteur = Math.min(HAUTEUR_MAX, Math.max(HAUTEUR_DEFAUT[nature], Math.ceil(l.hauteurLogosMm + 2)));
  const b: Record<string, any> = { hauteur_mm: hauteur };
  if (aTexte) b.zones = { ...l.zones };
  return b;
}

function variante(a: BandeAssemblee): Record<string, any> | null {
  const v: Record<string, any> = {};
  const e = bande(a.entete, 'entete');
  const p = bande(a.pied, 'pied');
  if (e) v.entete = e;
  if (p) v.pied = p;
  const logos: Logo[] = [];
  const vus = new Set<string>();
  for (const l of [...(a.entete?.logos ?? []), ...(a.pied?.logos ?? [])]) {
    if (vus.has(l.asset) || logos.length >= 8) continue;
    vus.add(l.asset);
    logos.push({ ...l });
  }
  if (logos.length) v.logos = logos;
  return Object.keys(v).length ? v : null;
}

async function bandeDepuisRef(
  archive: ArchiveDocx,
  refs: Map<string, { type: string; cible: string; externe: boolean }>,
  id: string | undefined,
  nature: 'entete' | 'pied',
  section: Section,
  ctx: ContexteImages,
  rapport: Rapport,
): Promise<BandeLue | null> {
  if (!id) return null;
  const rel = refs.get(id);
  const libelle = nature === 'entete' ? 'en-tete' : 'pied';
  const nom = rel && !rel.externe ? resoudreCible(rel.cible) : null;
  if (!nom || !RE_BANDE.test(nom) || !archive.noms.has(nom)) {
    rapport.ajouter(libelle, 'reference vers une partie introuvable ou hors liste, non reprise');
    return null;
  }
  const octets = await archive.lire(nom);
  if (!octets) return null;
  const relsNom = `word/_rels/${nom.slice('word/'.length)}.rels`;
  const relsOctets = archive.noms.has(relsNom) ? await archive.lire(relsNom) : null;
  return lireBande(octets, relsOctets, nature, section, ctx, rapport);
}

export async function construireModele(archive: ArchiveDocx): Promise<ResultatAnalyse> {
  const rapport = new Rapport();
  rapport.ajouter('corps du document', 'texte, tableaux et images du corps non importes, seul le modele est repris', 'corps_non_importe');

  const documentOctets = await lirePartie(archive, 'word/document.xml');
  if (!documentOctets) throw new ErreurDocx('docx_invalide', 'Document Word sans corps');
  const texteDocument = verifierSansDtd(documentOctets);
  const section = lireSection(dernierSectPr(texteDocument), rapport);

  const stylesOctets = await lirePartie(archive, 'word/styles.xml');
  const themeOctets = await lirePartie(archive, 'word/theme/theme1.xml');
  const theme = lireTheme(themeOctets ? analyserXml(themeOctets) : null);
  const styles = lireStyles(stylesOctets ? analyserXml(stylesOctets) : null, theme);
  const style = construireStyle(styles, section, rapport);

  const relsOctets = await lirePartie(archive, 'word/_rels/document.xml.rels');
  const refs = lireRelations(relsOctets ? analyserXml(relsOctets) : null);
  const typesIncorpores = /\/(?:oleObject|package|control|activeXControl)$/i;
  if (archive.objetsIncorpores || Array.from(refs.values()).some((r) => typesIncorpores.test(r.type))) {
    rapport.ajouter('objet incorpore', 'objet incorpore non repris (OLE, ActiveX ou document embarque)', 'objet_incorpore');
  }
  const ctx: ContexteImages = { archive, images: new Map(), octetsTotal: { n: 0 }, cache: new Map() };

  const defaut: BandeAssemblee = {
    entete: await bandeDepuisRef(archive, refs, section.entetes.defaut, 'entete', section, ctx, rapport),
    pied: await bandeDepuisRef(archive, refs, section.pieds.defaut, 'pied', section, ctx, rapport),
  };
  const premiere: BandeAssemblee = { entete: null, pied: null };
  if (section.entetes.premiere || section.pieds.premiere) {
    if (section.premierePageDistincte) {
      premiere.entete = await bandeDepuisRef(archive, refs, section.entetes.premiere, 'entete', section, ctx, rapport);
      premiere.pied = await bandeDepuisRef(archive, refs, section.pieds.premiere, 'pied', section, ctx, rapport);
    } else {
      rapport.ajouter('premiere page', 'en-tete ou pied de premiere page ignore, la premiere page n\'est pas distincte dans le document', 'garde_sans_titlepg');
    }
  }
  if (section.entetes.paire || section.pieds.paire) {
    rapport.ajouter('pages paires', 'en-tete ou pied des pages paires non repris', 'en_tete_pair');
  }

  const pages: Record<string, any> = {};
  const corps = variante(defaut);
  if (corps) {
    pages.corps = corps;
    pages.annexes = JSON.parse(JSON.stringify(corps));
  }
  const garde = variante(premiere);
  if (garde) pages.garde = garde;

  const contenu: Record<string, any> = {
    format: FORMAT_MODELE,
    version: VERSION_MODELE,
    structure: { sections: [], sections_donnees: [...SECTIONS_DONNEES] },
  };
  if (Object.keys(style).length) contenu.style = style;
  if (Object.keys(pages).length) contenu.identite = { pages };

  return { contenu, rapport: rapport.vers(), logos: ctx.images, entrees: archive.entrees, categories: rapport.categories() };
}
