import { TEMPLATE_KEYS } from './reportCustomSections';
import { jsonCanonique, validerContenu } from './reportTemplates';
import type { ErreurModele } from './reportTemplates';

export type Carte = Record<string, any>;

export interface CarteEcriture {
  get(cle: string): any;
  set(cle: string, valeur: any): unknown;
  delete(cle: string): unknown;
  keys(): Iterable<string>;
}

export interface Meta { format: unknown; version: unknown; rendu?: unknown }

export const CLE_MAX = 120;
const VARIANTES = '(?:garde|corps|annexes)';
const RE_ATOMIQUES = [
  /^structure\.sections_donnees$/,
  /^structure\.blocks$/,
  /^style\.palette$/,
  /^neutralisation\.confiance\.(?:domaines|plages)$/,
  new RegExp(`^identite\\.pages\\.${VARIANTES}\\.(?:logos|(?:entete|pied)\\.(?:fond|texte)|garde\\.fond)$`),
];
const RE_SECTION = /^structure\.section\.([a-z0-9_]{1,40})\.(titre|texte_fixe|obligatoire|editable|starter_text)$/;
const SECTION_FIELDS = ['titre', 'texte_fixe', 'obligatoire', 'editable', 'starter_text'];
const RE_SCALAIRES = [
  /^structure\.sections$/,
  /^style\.page\.format$/,
  /^style\.page\.marges_mm\.(?:haut|bas|gauche|droite)$/,
  /^style\.polices\.(?:corps|titres|mono)$/,
  /^style\.corps\.(?:taille_pt|interligne|couleur)$/,
  /^style\.titres\.h[123]\.(?:taille_pt|couleur|graisse)$/,
  /^style\.accent$/,
  /^identite\.(?:organisation|classification|pied_texte)$/,
  /^identite\.filigrane\.(?:texte_brouillon|opacite)$/,
  new RegExp(`^identite\\.pages\\.${VARIANTES}\\.(?:entete|pied)\\.(?:hauteur_mm|filet_pt|zones\\.(?:gauche|centre|droite))$`),
  new RegExp(`^identite\\.pages\\.${VARIANTES}\\.garde\\.(?:titre|sous_titre|bloc_affaire)$`),
];
const HAUTEUR_DEFAUT: Record<string, number> = { entete: 15, pied: 12 };
const META = new Set(['format', 'version', 'rendu']);

const estObjet = (v: unknown): v is Record<string, any> => typeof v === 'object' && v !== null && !Array.isArray(v);
const copie = (v: any): any => (v === undefined ? undefined : JSON.parse(JSON.stringify(v)));
const egal = (a: unknown, b: unknown): boolean => {
  if (a === undefined || b === undefined) return a === b;
  return jsonCanonique(a) === jsonCanonique(b);
};
const aCle = (o: object, k: string): boolean => Object.prototype.hasOwnProperty.call(o, k);

export function estAtomique(cle: string): boolean {
  return RE_ATOMIQUES.some((r) => r.test(cle));
}

export function cleAutorisee(cle: unknown): boolean {
  if (typeof cle !== 'string' || cle.length === 0 || cle.length > CLE_MAX) return false;
  return estAtomique(cle) || RE_SECTION.test(cle) || RE_SCALAIRES.some((r) => r.test(cle));
}

export function aplatir(contenu: any): Carte {
  const sortie: Carte = {};
  if (!estObjet(contenu)) return sortie;
  const marcher = (valeur: any, chemin: string) => {
    if (estAtomique(chemin) || !estObjet(valeur)) {
      if (valeur !== undefined) sortie[chemin] = copie(valeur);
      return;
    }
    for (const k of Object.keys(valeur)) marcher(valeur[k], chemin ? `${chemin}.${k}` : k);
  };
  for (const k of Object.keys(contenu)) {
    if (META.has(k)) continue;
    if (k === 'structure' && estObjet(contenu.structure)) {
      const s = contenu.structure;
      if (Array.isArray(s.sections)) {
        const ordre: string[] = [];
        for (const e of s.sections) {
          if (!estObjet(e) || typeof e.cle !== 'string') continue;
          ordre.push(e.cle);
          for (const f of SECTION_FIELDS) {
            if (aCle(e, f) && e[f] !== undefined) sortie[`structure.section.${e.cle}.${f}`] = copie(e[f]);
          }
        }
        sortie['structure.sections'] = ordre;
      }
      for (const sk of Object.keys(s)) if (sk !== 'sections') marcher(s[sk], `structure.${sk}`);
      continue;
    }
    marcher(contenu[k], k);
  }
  return sortie;
}

function poser(racine: Record<string, any>, segments: string[], valeur: any): void {
  let v = racine;
  for (const s of segments.slice(0, -1)) {
    if (!estObjet(v[s])) v[s] = {};
    v = v[s];
  }
  v[segments[segments.length - 1]] = copie(valeur);
}

export function reconstituer(carte: Carte, meta: Meta): any {
  const contenu: Record<string, any> = { format: meta.format, version: meta.version };
  if (meta.rendu !== undefined) contenu.rendu = meta.rendu;
  contenu.structure = {};
  const ordre = Array.isArray(carte['structure.sections']) ? carte['structure.sections'] : null;
  if (ordre) {
    const vues = new Set<string>();
    const sections: any[] = [];
    for (const cle of ordre) {
      if (typeof cle !== 'string' || vues.has(cle)) continue;
      vues.add(cle);
      const s: Record<string, any> = { cle };
      for (const f of SECTION_FIELDS) {
        const k = `structure.section.${cle}.${f}`;
        if (aCle(carte, k) && carte[k] !== undefined) s[f] = copie(carte[k]);
      }
      sections.push(s);
    }
    contenu.structure.sections = sections;
  }
  for (const cle of Object.keys(carte)) {
    if (cle === 'structure.sections' || RE_SECTION.test(cle) || !cleAutorisee(cle) || carte[cle] === undefined) continue;
    poser(contenu, cle.split('.'), carte[cle]);
  }
  return contenu;
}

export function normaliserHauteurs(contenu: any): any {
  const pages = contenu?.identite?.pages;
  if (!estObjet(pages)) return contenu;
  for (const variante of Object.values(pages)) {
    if (!estObjet(variante)) continue;
    for (const [bande, hauteur] of Object.entries(HAUTEUR_DEFAUT)) {
      const b = (variante as any)[bande];
      if (estObjet(b) && typeof b.hauteur_mm !== 'number') b.hauteur_mm = hauteur;
    }
  }
  return contenu;
}

function ecrireCle(carte: CarteEcriture, cle: string, valeur: any): void {
  if (!cleAutorisee(cle)) return;
  if (valeur === undefined) {
    if (carte.get(cle) !== undefined) carte.delete(cle);
    return;
  }
  if (!egal(carte.get(cle), valeur)) carte.set(cle, copie(valeur));
}

function ecrireSection(carte: CarteEcriture, cle: string, valeur: any): void {
  const s = estObjet(valeur) ? valeur : {};
  for (const f of SECTION_FIELDS) ecrireCle(carte, `structure.section.${cle}.${f}`, aCle(s, f) ? s[f] : undefined);
}

function lireOrdre(carte: CarteEcriture): string[] {
  const o = carte.get('structure.sections');
  return Array.isArray(o) ? o.filter((c) => typeof c === 'string') : [];
}

function poserProfond(base: any, chemin: Array<string | number>, valeur: any): any {
  const racine = copie(base) ?? (typeof chemin[0] === 'number' ? [] : {});
  let v = racine;
  for (let i = 0; i < chemin.length - 1; i += 1) {
    const k = chemin[i] as any;
    const suivant = chemin[i + 1];
    if (v[k] === null || typeof v[k] !== 'object' || Array.isArray(v[k]) !== (typeof suivant === 'number')) {
      v[k] = typeof suivant === 'number' ? [] : {};
    }
    v = v[k];
  }
  const dernier = chemin[chemin.length - 1] as any;
  if (valeur === undefined) {
    if (Array.isArray(v)) v.splice(Number(dernier), 1);
    else delete v[dernier];
  } else {
    v[dernier] = copie(valeur);
  }
  return racine;
}

export function ecrire(carte: CarteEcriture, chemin: Array<string | number>, valeur: any): void {
  if (!Array.isArray(chemin) || chemin.length === 0) return;
  if (chemin[0] === 'structure' && chemin[1] === 'sections') {
    if (chemin.length === 2) {
      const liste = Array.isArray(valeur) ? valeur.filter((e) => estObjet(e) && typeof e.cle === 'string') : [];
      ecrireCle(carte, 'structure.sections', liste.map((e: any) => e.cle));
      for (const e of liste) ecrireSection(carte, e.cle, e);
      return;
    }
    const ordre = lireOrdre(carte);
    const index = chemin[2];
    if (typeof index !== 'number' || !Number.isInteger(index) || index < 0 || index >= ordre.length) return;
    const cle = ordre[index];
    if (chemin.length === 3) {
      if (valeur === undefined) ecrireCle(carte, 'structure.sections', ordre.filter((_, i) => i !== index));
      else ecrireSection(carte, cle, valeur);
      return;
    }
    if (chemin.length === 4 && typeof chemin[3] === 'string') ecrireCle(carte, `structure.section.${cle}.${chemin[3]}`, valeur);
    return;
  }
  const segments = chemin.map(String);
  for (let i = segments.length; i >= 1; i -= 1) {
    const prefixe = segments.slice(0, i).join('.');
    if (!estAtomique(prefixe)) continue;
    if (i === segments.length) {
      ecrireCle(carte, prefixe, valeur);
      return;
    }
    const actuel = carte.get(prefixe);
    const reste = chemin.slice(i).map((k) => (typeof k === 'number' ? k : String(k)));
    if (actuel === undefined && valeur === undefined) return;
    ecrireCle(carte, prefixe, poserProfond(actuel === undefined ? (typeof reste[0] === 'number' ? [] : {}) : actuel, reste, valeur));
    return;
  }
  const prefixe = segments.join('.');
  const nouvelles: Carte = valeur === undefined ? {} : (() => {
    const enveloppe: Record<string, any> = {};
    poser(enveloppe, segments, valeur);
    return aplatir(enveloppe);
  })();
  const anciennes = Array.from(carte.keys()).filter((k) => k === prefixe || k.startsWith(`${prefixe}.`));
  for (const k of anciennes) if (!aCle(nouvelles, k)) ecrireCle(carte, k, undefined);
  for (const k of Object.keys(nouvelles)) ecrireCle(carte, k, nouvelles[k]);
}

export function validerFeuille(
  cle: string,
  valeur: unknown,
  options: { assets: Set<string> },
): { ok: boolean; erreurs: ErreurModele[] } {
  if (!cleAutorisee(cle)) return { ok: false, erreurs: [{ chemin: String(cle), message: 'cle non autorisee' }] };
  const carte: Carte = { [cle]: valeur };
  // Leaves arrive one by one, so a reserved key is checked as the editable section it has to be.
  const markEditable = (section: string) => {
    const leaf = `structure.section.${section}.editable`;
    if (TEMPLATE_KEYS.includes(section) && leaf !== cle) carte[leaf] = true;
  };
  if (cle === 'structure.sections') {
    const liste = Array.isArray(valeur) ? valeur : null;
    const valide = liste !== null && liste.length <= 50
      && liste.every((c) => typeof c === 'string' && /^[a-z0-9_]{1,40}$/.test(c))
      && new Set(liste).size === liste.length;
    if (!valide) return { ok: false, erreurs: [{ chemin: cle, message: 'liste de cles de section uniques attendue' }] };
    for (const c of liste as string[]) {
      carte[`structure.section.${c}.titre`] = 'x';
      markEditable(c);
    }
  }
  const m = RE_SECTION.exec(cle);
  if (m) {
    carte['structure.sections'] = [m[1]];
    if (m[2] !== 'titre') carte[`structure.section.${m[1]}.titre`] = 'x';
    markEditable(m[1]);
  }
  const contenu = normaliserHauteurs(reconstituer(carte, { format: 'heimdall-report-template', version: 1 }));
  return validerContenu(contenu, options);
}

export function fusion3(base: Carte, brouillon: Carte, derniere: Carte): Carte {
  const sortie: Carte = {};
  const cles = new Set([...Object.keys(base), ...Object.keys(brouillon), ...Object.keys(derniere)]);
  for (const k of cles) {
    const retenue = egal(brouillon[k], base[k]) ? derniere[k] : brouillon[k];
    if (retenue !== undefined) sortie[k] = copie(retenue);
  }
  fusionnerOrdre(base, brouillon, derniere, sortie);
  return sortie;
}

function listeCles(valeur: unknown): string[] {
  return Array.isArray(valeur) ? valeur.filter((c): c is string => typeof c === 'string') : [];
}

function fusionnerOrdre(base: Carte, brouillon: Carte, derniere: Carte, sortie: Carte): void {
  const ordreBase = listeCles(base['structure.sections']);
  const ordreBrouillon = listeCles(brouillon['structure.sections']);
  const ordreDerniere = listeCles(derniere['structure.sections']);
  if (egal(brouillon['structure.sections'], base['structure.sections'])) return;
  const dansBase = new Set(ordreBase);
  const dansBrouillon = new Set(ordreBrouillon);
  const dansDerniere = new Set(ordreDerniere);
  const feuilles = (carte: Carte, cle: string) => Object.keys(carte).filter((k) => k.startsWith(`structure.section.${cle}.`));
  const editee = (cle: string) => feuilles(brouillon, cle).some((k) => !egal(brouillon[k], base[k]));
  const ordre: string[] = [];
  for (const cle of ordreBrouillon) {
    if (dansBase.has(cle) && !dansDerniere.has(cle) && !editee(cle)) continue;
    ordre.push(cle);
    if (dansBase.has(cle) && !dansDerniere.has(cle)) {
      for (const k of feuilles(brouillon, cle)) sortie[k] = copie(brouillon[k]);
    }
  }
  for (const cle of ordreDerniere) {
    if (!dansBase.has(cle) && !dansBrouillon.has(cle)) ordre.push(cle);
  }
  sortie['structure.sections'] = ordre;
}

export function champsModifies(a: Carte, b: Carte): string[] {
  const cles = new Set([...Object.keys(a), ...Object.keys(b)]);
  return Array.from(cles).filter((k) => !egal(a[k], b[k])).sort();
}
