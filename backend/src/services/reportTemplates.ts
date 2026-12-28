import crypto from 'crypto';
import { normaliserConfianceStricte } from './reportConfiance';
import { CALLOUT_TONES, CUSTOM_KEYS, INTERIM_KEY, TEMPLATE_KEYS, isValidLabel } from './reportCustomSections';

export const FORMAT_MODELE = 'heimdall-report-template';
export const VERSION_MODELE = 1;
export const TAILLE_MAX_OCTETS = 65536;
export const RENDU_INTEGRE = 'heimdall-v1';

export const CATALOGUE_POLICES: readonly string[] = [
  'liberation-sans', 'liberation-serif', 'carlito', 'caladea', 'inter',
  'source-serif-4', 'ibm-plex-sans', 'ibm-plex-mono', 'noto-sans', 'merriweather',
];

export const CHAMPS_DYNAMIQUES: readonly string[] = [
  'structure', 'affaire', 'version', 'date', 'auteur', 'diffusion', 'page', 'pages',
];

export const SECTIONS_DONNEES: readonly string[] = [
  'summary', 'evidence', 'timeline', 'iocs', 'mitre', 'killchain', 'workflow', 'triage',
  'yara', 'threat_intel', 'bookmarks', 'hayabusa', 'sigma', 'custody', 'dfiq',
];

export interface ErreurModele { chemin: string; message: string; code?: string }
export interface ResultatValidation { ok: boolean; erreurs: ErreurModele[] }
export interface OptionsValidation { assets: Set<string> }

const RE_COULEUR = /^#[0-9a-fA-F]{6}$/;
const RE_SHA256 = /^[0-9a-f]{64}$/;
const RE_CLE_SECTION = /^[a-z0-9_]{1,40}$/;
const BLOCKS_MAX = 30;
const BLOCK_KEYS = ['id', 'title', 'tone', 'text'];
const RE_INTERDIT_LIGNE = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]/;
const RE_INTERDIT_MULTI = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]/;
const RE_SUBSTITUT_ISOLE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;
const RE_CHAMP = /\{\{([^{}]*)\}\}/g;

export function verifierTexte(valeur: string, { multiligne = false } = {}): string | null {
  if (RE_SUBSTITUT_ISOLE.test(valeur)) return 'caractere_interdit';
  if ((multiligne ? RE_INTERDIT_MULTI : RE_INTERDIT_LIGNE).test(valeur)) return 'caractere_interdit';
  return null;
}

export const longueurPoints = (valeur: string): number => Array.from(valeur).length;

const aCle = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);
const estObjet = (v: unknown): v is Record<string, any> => typeof v === 'object' && v !== null && !Array.isArray(v);

class Validation {
  erreurs: ErreurModele[] = [];
  refs: Array<{ chemin: string; asset: string }> = [];

  err(chemin: string, message: string, code?: string) {
    if (this.erreurs.length < 50) this.erreurs.push(code ? { chemin, message, code } : { chemin, message });
  }

  objet(v: unknown, chemin: string, cles: string[]): Record<string, any> | null {
    if (!estObjet(v)) { this.err(chemin, 'objet attendu'); return null; }
    for (const k of Object.keys(v)) if (!cles.includes(k)) this.err(`${chemin}.${k}`, 'cle inconnue');
    return v;
  }

  nombre(v: unknown, chemin: string, min: number, max: number) {
    if (typeof v !== 'number' || !Number.isFinite(v) || v < min || v > max || Object.is(v, -0)) {
      this.err(chemin, `nombre entre ${min} et ${max} attendu`);
      return;
    }
    if (Math.round(v * 100) / 100 !== v) this.err(chemin, 'au plus 2 decimales attendues');
  }

  couleur(v: unknown, chemin: string) {
    if (typeof v !== 'string' || !RE_COULEUR.test(v)) this.err(chemin, 'couleur #rrggbb attendue');
  }

  enumere(v: unknown, chemin: string, valeurs: readonly string[]) {
    if (typeof v !== 'string' || !valeurs.includes(v)) this.err(chemin, `valeur parmi ${valeurs.join(', ')} attendue`);
  }

  texte(v: unknown, chemin: string, max: number, { min = 0, champs = false, multiligne = false } = {}) {
    if (typeof v !== 'string') { this.err(chemin, 'texte attendu'); return; }
    const n = longueurPoints(v);
    if (n < min || n > max) { this.err(chemin, `texte de ${min} a ${max} caracteres attendu`); return; }
    if (verifierTexte(v, { multiligne })) { this.err(chemin, 'caractere interdit (controle, bidirectionnel, invisible ou substitut isole)', 'caractere_interdit'); return; }
    if (champs) {
      if (v.includes('{{{') || v.includes('}}}')) { this.err(chemin, 'accolades triples refusees', 'champ_mal_forme'); return; }
      const reste = v.replace(RE_CHAMP, (m, nom) => {
        if (!CHAMPS_DYNAMIQUES.includes(nom)) this.err(chemin, `champ dynamique inconnu: ${m}`);
        return '';
      });
      if (reste.includes('{{') || reste.includes('}}')) this.err(chemin, 'champ dynamique mal forme');
    }
  }

  asset(v: unknown, chemin: string) {
    if (typeof v !== 'string' || !RE_SHA256.test(v)) { this.err(chemin, 'sha256 en hexadecimal minuscule attendu'); return; }
    this.refs.push({ chemin, asset: v });
  }

  tableau(v: unknown, chemin: string, max: number): any[] | null {
    if (!Array.isArray(v)) { this.err(chemin, 'tableau attendu'); return null; }
    if (v.length > max) { this.err(chemin, `${max} elements au plus`); return null; }
    return v;
  }
}

function validateEditable(c: Validation, o: Record<string, any>, p: string) {
  // The report stores analyst text under these keys; a fixed text would hide it from the PDF.
  if (o.cle === INTERIM_KEY || CUSTOM_KEYS.includes(o.cle) || (TEMPLATE_KEYS.includes(o.cle) && o.editable !== true)) c.err(`${p}.cle`, 'cle reservee aux sections a rediger');
  if (aCle(o, 'editable') && typeof o.editable !== 'boolean') c.err(`${p}.editable`, 'booleen attendu');
  if (aCle(o, 'starter_text')) {
    if (o.editable !== true) c.err(`${p}.starter_text`, 'reserve a une section a rediger');
    c.texte(o.starter_text, `${p}.starter_text`, 5000, { multiligne: true });
  }
  if (o.editable !== true) return;
  if (!TEMPLATE_KEYS.includes(o.cle)) c.err(`${p}.cle`, 'une section a rediger attend une cle template_01 a template_10');
  if (aCle(o, 'texte_fixe')) c.err(`${p}.texte_fixe`, 'incompatible avec une section a rediger');
  if (typeof o.titre === 'string' && !isValidLabel(o.titre)) c.err(`${p}.titre`, 'caractere interdit', 'caractere_interdit');
}

function validateBlocks(c: Validation, v: unknown) {
  const seen = new Set<string>();
  c.tableau(v, 'structure.blocks', BLOCKS_MAX)?.forEach((e, i) => {
    const p = `structure.blocks[${i}]`;
    const o = c.objet(e, p, BLOCK_KEYS);
    if (!o) return;
    if (typeof o.id !== 'string' || !RE_CLE_SECTION.test(o.id)) c.err(`${p}.id`, 'identifiant [a-z0-9_] de 1 a 40 caracteres attendu');
    else if (seen.has(o.id)) c.err(`${p}.id`, 'identifiant duplique');
    else seen.add(o.id);
    if (!isValidLabel(o.title)) c.err(`${p}.title`, 'titre de 0 a 120 caracteres sans caractere invisible attendu', 'caractere_interdit');
    c.enumere(o.tone, `${p}.tone`, CALLOUT_TONES);
    c.texte(o.text, `${p}.text`, 5000, { multiligne: true });
  });
}

function validerStructure(c: Validation, v: unknown) {
  const s = c.objet(v, 'structure', ['sections', 'sections_donnees', 'blocks']);
  if (s && aCle(s, 'blocks')) validateBlocks(c, s.blocks);
  if (!s) return;
  if (aCle(s, 'sections')) {
    const liste = c.tableau(s.sections, 'structure.sections', 50);
    const vues = new Set<string>();
    liste?.forEach((e, i) => {
      const p = `structure.sections[${i}]`;
      const o = c.objet(e, p, ['cle', 'titre', 'texte_fixe', 'obligatoire', 'editable', 'starter_text']);
      if (!o) return;
      if (typeof o.cle !== 'string' || !RE_CLE_SECTION.test(o.cle)) c.err(`${p}.cle`, 'cle [a-z0-9_] de 1 a 40 caracteres attendue');
      else if (vues.has(o.cle)) c.err(`${p}.cle`, 'cle dupliquee');
      else vues.add(o.cle);
      c.texte(o.titre, `${p}.titre`, 120, { min: 1 });
      if (aCle(o, 'texte_fixe')) c.texte(o.texte_fixe, `${p}.texte_fixe`, 5000, { multiligne: true });
      if (aCle(o, 'obligatoire') && typeof o.obligatoire !== 'boolean') c.err(`${p}.obligatoire`, 'booleen attendu');
      validateEditable(c, o, p);
    });
  }
  if (aCle(s, 'sections_donnees')) {
    const liste = c.tableau(s.sections_donnees, 'structure.sections_donnees', SECTIONS_DONNEES.length);
    const vues = new Set<string>();
    liste?.forEach((e, i) => {
      const p = `structure.sections_donnees[${i}]`;
      c.enumere(e, p, SECTIONS_DONNEES);
      if (typeof e === 'string') {
        if (vues.has(e)) c.err(p, 'section dupliquee');
        vues.add(e);
      }
    });
  }
}

function validerStyle(c: Validation, v: unknown) {
  const s = c.objet(v, 'style', ['page', 'polices', 'corps', 'titres', 'palette', 'accent']);
  if (!s) return;
  if (aCle(s, 'page')) {
    const p = c.objet(s.page, 'style.page', ['format', 'marges_mm']);
    if (p) {
      if (aCle(p, 'format')) c.enumere(p.format, 'style.page.format', ['A4', 'Letter']);
      if (aCle(p, 'marges_mm')) {
        const m = c.objet(p.marges_mm, 'style.page.marges_mm', ['haut', 'bas', 'gauche', 'droite']);
        if (m) for (const k of Object.keys(m)) c.nombre(m[k], `style.page.marges_mm.${k}`, 5, 60);
      }
    }
  }
  if (aCle(s, 'polices')) {
    const p = c.objet(s.polices, 'style.polices', ['corps', 'titres', 'mono']);
    if (p) for (const k of Object.keys(p)) c.enumere(p[k], `style.polices.${k}`, CATALOGUE_POLICES);
  }
  if (aCle(s, 'corps')) {
    const o = c.objet(s.corps, 'style.corps', ['taille_pt', 'interligne', 'couleur']);
    if (o) {
      if (aCle(o, 'taille_pt')) c.nombre(o.taille_pt, 'style.corps.taille_pt', 6, 24);
      if (aCle(o, 'interligne')) c.nombre(o.interligne, 'style.corps.interligne', 0.8, 3);
      if (aCle(o, 'couleur')) c.couleur(o.couleur, 'style.corps.couleur');
    }
  }
  if (aCle(s, 'titres')) {
    const t = c.objet(s.titres, 'style.titres', ['h1', 'h2', 'h3']);
    if (t) {
      for (const k of Object.keys(t)) {
        const p = `style.titres.${k}`;
        const o = c.objet(t[k], p, ['taille_pt', 'couleur', 'graisse']);
        if (!o) continue;
        if (aCle(o, 'taille_pt')) c.nombre(o.taille_pt, `${p}.taille_pt`, 8, 48);
        if (aCle(o, 'couleur')) c.couleur(o.couleur, `${p}.couleur`);
        if (aCle(o, 'graisse')) c.enumere(o.graisse, `${p}.graisse`, ['normale', 'grasse']);
      }
    }
  }
  if (aCle(s, 'palette')) {
    c.tableau(s.palette, 'style.palette', 12)?.forEach((e, i) => c.couleur(e, `style.palette[${i}]`));
  }
  if (aCle(s, 'accent')) c.couleur(s.accent, 'style.accent');
}

function validerFond(c: Validation, v: unknown, p: string) {
  if (!estObjet(v)) { c.err(p, 'objet attendu'); return; }
  const type = v.type;
  if (type === 'couleur') {
    c.objet(v, p, ['type', 'couleur']);
    c.couleur(v.couleur, `${p}.couleur`);
  } else if (type === 'degrade') {
    c.objet(v, p, ['type', 'de', 'vers', 'angle']);
    c.couleur(v.de, `${p}.de`);
    c.couleur(v.vers, `${p}.vers`);
    if (aCle(v, 'angle')) c.nombre(v.angle, `${p}.angle`, 0, 360);
  } else if (type === 'image') {
    c.objet(v, p, ['type', 'asset', 'ajustement']);
    c.asset(v.asset, `${p}.asset`);
    if (aCle(v, 'ajustement')) c.enumere(v.ajustement, `${p}.ajustement`, ['couvrir', 'contenir']);
  } else {
    c.err(`${p}.type`, 'type de fond parmi couleur, degrade, image attendu');
  }
}

function validerBande(c: Validation, v: unknown, p: string) {
  const b = c.objet(v, p, ['hauteur_mm', 'fond', 'zones', 'filet_pt', 'texte']);
  if (!b) return;
  c.nombre(b.hauteur_mm, `${p}.hauteur_mm`, 0, 80);
  if (aCle(b, 'filet_pt')) c.nombre(b.filet_pt, `${p}.filet_pt`, 0, 3);
  if (aCle(b, 'texte')) {
    const t = c.objet(b.texte, `${p}.texte`, ['police', 'taille_pt', 'couleur']);
    if (t) {
      if (aCle(t, 'police')) c.enumere(t.police, `${p}.texte.police`, CATALOGUE_POLICES);
      if (aCle(t, 'taille_pt')) c.nombre(t.taille_pt, `${p}.texte.taille_pt`, 6, 14);
      if (aCle(t, 'couleur')) c.couleur(t.couleur, `${p}.texte.couleur`);
    }
  }
  if (aCle(b, 'fond')) validerFond(c, b.fond, `${p}.fond`);
  if (aCle(b, 'zones')) {
    const z = c.objet(b.zones, `${p}.zones`, ['gauche', 'centre', 'droite']);
    if (z) for (const k of Object.keys(z)) c.texte(z[k], `${p}.zones.${k}`, 200, { champs: true });
  }
}

function validerVariante(c: Validation, v: unknown, p: string) {
  const o = c.objet(v, p, ['entete', 'pied', 'logos', 'garde']);
  if (!o) return;
  if (aCle(o, 'entete')) validerBande(c, o.entete, `${p}.entete`);
  if (aCle(o, 'pied')) validerBande(c, o.pied, `${p}.pied`);
  if (aCle(o, 'logos')) {
    const vus = new Set<string>();
    c.tableau(o.logos, `${p}.logos`, 8)?.forEach((e, i) => {
      const q = `${p}.logos[${i}]`;
      const l = c.objet(e, q, ['asset', 'x_mm', 'y_mm', 'largeur_mm']);
      if (!l) return;
      c.asset(l.asset, `${q}.asset`);
      if (typeof l.asset === 'string') {
        if (vus.has(l.asset)) c.err(`${q}.asset`, 'asset duplique dans les logos de la page');
        vus.add(l.asset);
      }
      c.nombre(l.x_mm, `${q}.x_mm`, 0, 300);
      c.nombre(l.y_mm, `${q}.y_mm`, 0, 400);
      c.nombre(l.largeur_mm, `${q}.largeur_mm`, 1, 300);
    });
  }
  if (aCle(o, 'garde')) {
    const g = c.objet(o.garde, `${p}.garde`, ['titre', 'sous_titre', 'bloc_affaire', 'fond']);
    if (g) {
      for (const k of ['titre', 'sous_titre']) if (aCle(g, k)) c.texte(g[k], `${p}.garde.${k}`, 200, { champs: true });
      if (aCle(g, 'bloc_affaire') && typeof g.bloc_affaire !== 'boolean') c.err(`${p}.garde.bloc_affaire`, 'booleen attendu');
      if (aCle(g, 'fond')) {
        if (estObjet(g.fond) && g.fond.type === 'degrade') c.err(`${p}.garde.fond.type`, 'fond couleur ou image attendu');
        else validerFond(c, g.fond, `${p}.garde.fond`);
      }
    }
  }
}

function validerIdentite(c: Validation, v: unknown) {
  const i = c.objet(v, 'identite', ['organisation', 'classification', 'pied_texte', 'pages', 'filigrane']);
  if (!i) return;
  if (aCle(i, 'organisation')) c.texte(i.organisation, 'identite.organisation', 120);
  if (aCle(i, 'classification')) c.texte(i.classification, 'identite.classification', 60);
  if (aCle(i, 'pied_texte')) c.texte(i.pied_texte, 'identite.pied_texte', 500, { champs: true });
  if (aCle(i, 'pages')) {
    const p = c.objet(i.pages, 'identite.pages', ['garde', 'corps', 'annexes']);
    if (p) for (const k of Object.keys(p)) validerVariante(c, p[k], `identite.pages.${k}`);
  }
  if (aCle(i, 'filigrane')) {
    const f = c.objet(i.filigrane, 'identite.filigrane', ['texte_brouillon', 'opacite']);
    if (f) {
      if (aCle(f, 'texte_brouillon')) c.texte(f.texte_brouillon, 'identite.filigrane.texte_brouillon', 40, { min: 1 });
      if (aCle(f, 'opacite')) c.nombre(f.opacite, 'identite.filigrane.opacite', 0, 1);
    }
  }
}

function validerNeutralisation(c: Validation, v: unknown) {
  const n = c.objet(v, 'neutralisation', ['confiance']);
  if (!n || !aCle(n, 'confiance')) return;
  const conf = c.objet(n.confiance, 'neutralisation.confiance', ['domaines', 'plages']);
  if (!conf) return;
  const r = normaliserConfianceStricte(conf);
  if ('erreurs' in r) for (const e of r.erreurs) c.err(`neutralisation.confiance.${e.chemin}`, e.message);
}

export function validerContenu(contenu: unknown, options: OptionsValidation): ResultatValidation {
  const c = new Validation();
  if (!estObjet(contenu)) {
    c.err('', 'objet attendu');
    return { ok: false, erreurs: c.erreurs };
  }
  let taille = 0;
  try {
    taille = Buffer.byteLength(JSON.stringify(contenu), 'utf8');
  } catch {
    c.err('', 'contenu non serialisable');
    return { ok: false, erreurs: c.erreurs };
  }
  if (taille > TAILLE_MAX_OCTETS) {
    c.err('', `taille maximale de ${TAILLE_MAX_OCTETS} octets depassee`);
    return { ok: false, erreurs: c.erreurs };
  }
  c.objet(contenu, '', ['format', 'version', 'rendu', 'structure', 'style', 'identite', 'neutralisation']);
  if (contenu.format !== FORMAT_MODELE) c.err('format', `format ${FORMAT_MODELE} attendu`);
  if (contenu.version !== VERSION_MODELE) c.err('version', `version ${VERSION_MODELE} attendue`);
  if (aCle(contenu, 'rendu') && contenu.rendu !== RENDU_INTEGRE) c.err('rendu', `rendu ${RENDU_INTEGRE} attendu`);
  if (!aCle(contenu, 'structure')) c.err('structure', 'structure requise');
  else validerStructure(c, contenu.structure);
  if (aCle(contenu, 'style')) validerStyle(c, contenu.style);
  if (aCle(contenu, 'identite')) validerIdentite(c, contenu.identite);
  if (aCle(contenu, 'neutralisation')) validerNeutralisation(c, contenu.neutralisation);
  for (const r of c.refs) {
    if (!options.assets.has(r.asset)) c.err(r.chemin, 'asset inconnu pour ce modele');
  }
  return { ok: c.erreurs.length === 0, erreurs: c.erreurs };
}

export function jsonCanonique(valeur: unknown): string {
  const tri = (v: any): any => {
    if (Array.isArray(v)) return v.map(tri);
    if (v && typeof v === 'object') {
      const sortie: Record<string, any> = {};
      for (const k of Object.keys(v).sort()) sortie[k] = tri(v[k]);
      return sortie;
    }
    return v;
  };
  return JSON.stringify(tri(valeur));
}

export function empreinteContenu(contenu: unknown): string {
  return crypto.createHash('sha256').update(jsonCanonique(contenu), 'utf8').digest('hex');
}

export function contenuIntegre(): any {
  return {
    format: FORMAT_MODELE,
    version: VERSION_MODELE,
    rendu: RENDU_INTEGRE,
    structure: { sections: [], sections_donnees: [...SECTIONS_DONNEES] },
    style: { accent: '#00d4ff' },
    identite: { organisation: 'Heimdall DFIR', classification: 'CONFIDENTIEL', pied_texte: '' },
  };
}

export function contenuDepuisConfigLegacy(config: any): any {
  const cfg = estObjet(config) ? config : {};
  const sections = Array.isArray(cfg.sections)
    ? Array.from(new Set(cfg.sections.filter((s: unknown) => typeof s === 'string' && SECTIONS_DONNEES.includes(s))))
    : [...SECTIONS_DONNEES];
  const contenu: any = {
    format: FORMAT_MODELE,
    version: VERSION_MODELE,
    structure: { sections: [], sections_donnees: sections },
  };
  const identite: Record<string, string> = {};
  if (typeof cfg.organization === 'string' && cfg.organization) identite.organisation = cfg.organization;
  if (typeof cfg.classification === 'string' && cfg.classification) identite.classification = cfg.classification;
  if (typeof cfg.footer_text === 'string' && cfg.footer_text) identite.pied_texte = cfg.footer_text;
  if (Object.keys(identite).length) contenu.identite = identite;
  if (typeof cfg.color_accent === 'string' && RE_COULEUR.test(cfg.color_accent)) contenu.style = { accent: cfg.color_accent };
  return contenu;
}

export function fusionnerConfigLegacy(actuel: any, config: any): any {
  const derive = contenuDepuisConfigLegacy(config);
  const r: any = JSON.parse(JSON.stringify(actuel));
  r.structure = { ...(r.structure ?? {}), sections_donnees: derive.structure.sections_donnees };
  const identite: Record<string, any> = { ...(r.identite ?? {}) };
  for (const k of ['organisation', 'classification', 'pied_texte']) delete identite[k];
  Object.assign(identite, derive.identite ?? {});
  if (Object.keys(identite).length) r.identite = identite;
  else delete r.identite;
  const style: Record<string, any> = { ...(r.style ?? {}) };
  delete style.accent;
  if (derive.style?.accent) style.accent = derive.style.accent;
  if (Object.keys(style).length) r.style = style;
  else delete r.style;
  return r;
}

export function configDepuisContenu(contenu: any, existante: any = {}): Record<string, any> {
  const base = estObjet(existante) ? { ...existante } : {};
  const config: Record<string, any> = { ...base };
  config.sections = [...(contenu?.structure?.sections_donnees ?? [])];
  const identite = contenu?.identite ?? {};
  const set = (cle: string, valeur: unknown) => {
    if (valeur === undefined) delete config[cle];
    else config[cle] = valeur;
  };
  set('organization', identite.organisation);
  set('classification', identite.classification);
  set('footer_text', identite.pied_texte);
  set('color_accent', contenu?.style?.accent);
  return config;
}

export interface CandidatResolution { revisionId: string; [cle: string]: any }
export type SourceResolution = 'rapport' | 'affaire' | 'plateforme' | 'integre';

export function choisirResolution(candidats: {
  rapport: CandidatResolution | null;
  affaire: CandidatResolution | null;
  plateforme: CandidatResolution | null;
  integre: CandidatResolution | null;
}): { source: SourceResolution } & CandidatResolution {
  for (const source of ['rapport', 'affaire', 'plateforme', 'integre'] as SourceResolution[]) {
    const c = candidats[source];
    if (c) return { source, ...c };
  }
  throw new Error('modele integre introuvable');
}
