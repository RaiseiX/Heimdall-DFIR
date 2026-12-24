import { neutraliserIoc, neutraliserTexte } from './reportNeutralisation';
import { MARGIN_SIDES } from './reportPageMargins';
import { assainirLibelle } from './reportMentionsModele';
import { PASSAGE_NODE } from './reportAudienceModel';
import { CALLOUT_NODE, orderSections, readSectionOrder } from './reportCustomSections';

export const LIMITE_CASES = 4_000_000;
export const LIMITE_CASES_TOTAL = 12_000_000;
export const UNITES_MAX = 20000;

let budget: { restant: number } | null = null;
export const SEUIL_SIMILARITE = 0.5;
const CANDIDATS_MAX = 20;

export type OpMot = '=' | '+' | '-';
export interface Mot { op: OpMot; texte: string; }
export interface Repere { nature: string | null; confiance: string | null; }
export interface Restriction { audiences: string | null; tlp: string | null; }
export interface Change<T> { before: T | null; after: T | null; }
export interface Unite { type: string; texte: string; cle: string; repere?: Repere; sous?: string; restriction?: Restriction; }
export type Statut = 'identique' | 'ajoute' | 'supprime' | 'modifie' | 'remplace';

export interface UniteDiff {
  statut: Statut;
  type: string;
  texte?: string;
  avant?: string;
  apres?: string;
  mots?: Mot[];
  format?: boolean;
  repere?: { avant: Repere; apres: Repere };
  restriction?: Change<Restriction>;
}

export interface SectionDiff { cle: string; modifie: boolean; unites: UniteDiff[]; audiences?: Change<string>; title?: Change<string>; }
export interface ResumeDiff { ajoutes: number; supprimes: number; modifies: number; remplaces: number; }
export interface ResultatDiff { sections: SectionDiff[]; resume: ResumeDiff; tronque?: boolean; tlp?: Change<string>; page_margins?: Change<Record<string, number>>; section_order?: Change<string>; }

const LISTES = new Set(['bulletList', 'orderedList', 'taskList']);

const LIBELLE_BLOC_MAX = 120;
const CONTROLES_BLOC_RE = new RegExp('[\\u0000-\\u001F\\u007F-\\u009F\\u2028\\u2029]', 'g');

function propre(valeur: unknown): string {
  const brut = typeof valeur === 'string' ? valeur : '';
  const net = assainirLibelle(brut.replace(CONTROLES_BLOC_RE, ' ')).replace(/\s+/g, ' ').trim();
  return net.length > LIBELLE_BLOC_MAX ? `${net.slice(0, LIBELLE_BLOC_MAX - 1)}…` : net;
}

const libre = (valeur: unknown): string => neutraliserTexte(propre(valeur));

function utc(iso: unknown): string {
  if (typeof iso !== 'string') return 'date inconnue';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? 'date inconnue' : `${d.toISOString().slice(0, 19).replace('T', ' ')} UTC`;
}

const ANALYSES_LIBELLES: Record<string, string> = {
  matrice_risque: 'matrice de risque',
  attack: 'ATT&CK',
  chronologie: 'chronologie',
  graphique: 'graphiques',
};

function libelleBlocSource(a: any): string {
  const fige = a.fige && typeof a.fige === 'object' ? a.fige : {};
  let sujet: string;
  switch (a.type) {
    case 'ioc': {
      const type = typeof fige.type === 'string' ? fige.type : '';
      const valeur = neutraliserIoc(type, propre(fige.valeur));
      sujet = `IOC ${valeur}`;
      break;
    }
    case 'preuve':
      sujet = `Preuve ${libre(fige.nom)}`;
      break;
    case 'evenement':
      sujet = `Événement ${fige.horodatage ? utc(fige.horodatage) : 'sans horodatage'}${fige.hote ? ` ${libre(fige.hote)}` : ''}`;
      break;
    case 'technique':
      sujet = `Technique ${libre(fige.techniqueId)} ${libre(fige.nom)}`.trim();
      break;
    case 'carnet':
      sujet = `Carnet ${libre(fige.titre)}`;
      break;
    default:
      sujet = 'Source';
  }
  return `${sujet} — valeur figée le ${utc(a.figeLe)}`;
}

function libelleBlocAnalyse(a: any): string {
  const nom = typeof a.type === 'string' && Object.prototype.hasOwnProperty.call(ANALYSES_LIBELLES, a.type) ? ANALYSES_LIBELLES[a.type] : 'inconnue';
  return `Analyse ${nom} — relevé le ${utc(a.releveLe)}`;
}

function texteNoeud(noeud: any): string {
  if (!noeud || typeof noeud !== 'object') return '';
  if (typeof noeud.t === 'string') return noeud.t;
  if (noeud.n === 'hardBreak') return '\n';
  if (noeud.n === 'pageBreak') return '[saut de page]';
  if (noeud.n === 'image') {
    const a = noeud.a && typeof noeud.a === 'object' ? noeud.a : {};
    const legende = typeof a.legende === 'string' ? a.legende : '';
    const sha = typeof a.sha256 === 'string' && /^[0-9a-f]{64}$/.test(a.sha256) ? a.sha256.slice(0, 16) : '';
    const details = [sha];
    if (Number.isInteger(a.largeur) && a.largeur >= 10 && a.largeur < 100) details.push(`${a.largeur} %`);
    if (a.alignement === 'gauche' || a.alignement === 'droite') details.push(a.alignement);
    const marque = details.filter(Boolean).join(' · ');
    return (legende ? legende + ' ' : '') + (marque ? `[image ${marque}]` : '[image]');
  }
  if (noeud.n === 'footnote') return typeof noeud.a?.texte === 'string' ? ` [note : ${noeud.a.texte}]` : '';
  if (noeud.n === 'blocSource') return libelleBlocSource(noeud.a && typeof noeud.a === 'object' ? noeud.a : {});
  if (noeud.n === 'blocAnalyse') return libelleBlocAnalyse(noeud.a && typeof noeud.a === 'object' ? noeud.a : {});
  if (noeud.n === 'mention') return typeof noeud.a?.libelle === 'string' ? noeud.a.libelle : '';
  const enfants: any[] = Array.isArray(noeud.c) ? noeud.c : [];
  const inline = enfants.every((e) => e && typeof e.t === 'string' || e?.n === 'hardBreak' || e?.n === 'mention' || e?.n === 'footnote');
  const sep = noeud.n === 'tableRow' ? ' | ' : inline ? '' : '\n';
  return enfants.map(texteNoeud).join(sep);
}

function repereDe(noeud: any): Repere | undefined {
  if (!noeud || noeud.n !== 'paragraph' || !noeud.a || typeof noeud.a !== 'object') return undefined;
  const nature = typeof noeud.a.nature === 'string' ? noeud.a.nature : null;
  const confiance = typeof noeud.a.confiance === 'string' ? noeud.a.confiance : null;
  return nature === null && confiance === null ? undefined : { nature, confiance };
}

function unite(noeud: any): Unite {
  const repere = repereDe(noeud);
  const bloc = noeud && (noeud.n === 'blocSource' || noeud.n === 'blocAnalyse') && typeof noeud.a?.type === 'string';
  return {
    ...(bloc ? { sous: noeud.a.type } : {}),
    type: typeof noeud?.n === 'string' ? noeud.n : 'text',
    texte: texteNoeud(noeud),
    cle: JSON.stringify(noeud),
    ...(repere ? { repere } : {}),
  };
}

function withRestriction(u: Unite, restriction: Restriction): Unite {
  return { ...u, restriction, cle: JSON.stringify([u.cle, restriction]) };
}

export function unitesDeSection(noeuds: any[]): Unite[] {
  const sortie: Unite[] = [];
  for (const noeud of Array.isArray(noeuds) ? noeuds : []) {
    if (noeud && noeud.n === PASSAGE_NODE) {
      const restriction = { audiences: noeud.a?.audiences ?? null, tlp: noeud.a?.tlp ?? null };
      for (const u of unitesDeSection(noeud.c)) sortie.push(withRestriction(u, restriction));
    } else if (noeud && noeud.n === CALLOUT_NODE) {
      sortie.push({ type: CALLOUT_NODE, texte: typeof noeud.a?.title === 'string' ? noeud.a.title : '', cle: JSON.stringify({ callout: noeud.a ?? {} }) });
      // Moving a block into or out of a callout must show, even when its text is unchanged.
      for (const u of unitesDeSection(noeud.c)) sortie.push({ ...u, cle: JSON.stringify([CALLOUT_NODE, u.cle]) });
    } else if (noeud && LISTES.has(noeud.n)) {
      for (const item of Array.isArray(noeud.c) ? noeud.c : []) sortie.push(unite(item));
    } else if (noeud && noeud.n === 'table') {
      const legende = noeud.a && typeof noeud.a.legende === 'string' ? noeud.a.legende : '';
      if (legende) sortie.push({ type: 'tableLegende', texte: legende, cle: JSON.stringify({ legende }) });
      for (const ligne of Array.isArray(noeud.c) ? noeud.c : []) sortie.push(unite(ligne));
    } else {
      sortie.push(unite(noeud));
    }
  }
  return sortie;
}

function aligner(a: string[], b: string[]): Array<[number, number]> | null {
  let debut = 0;
  while (debut < a.length && debut < b.length && a[debut] === b[debut]) debut += 1;
  let finA = a.length;
  let finB = b.length;
  while (finA > debut && finB > debut && a[finA - 1] === b[finB - 1]) { finA -= 1; finB -= 1; }
  const n = finA - debut;
  const m = finB - debut;
  if (n * m > LIMITE_CASES || (budget !== null && n * m > budget.restant)) return null;
  if (budget !== null) budget.restant -= n * m;
  const paires: Array<[number, number]> = [];
  for (let i = 0; i < debut; i += 1) paires.push([i, i]);
  if (n > 0 && m > 0) {
    const largeur = m + 1;
    const table = new Uint32Array((n + 1) * largeur);
    for (let i = n - 1; i >= 0; i -= 1) {
      for (let j = m - 1; j >= 0; j -= 1) {
        table[i * largeur + j] = a[debut + i] === b[debut + j]
          ? table[(i + 1) * largeur + j + 1] + 1
          : Math.max(table[(i + 1) * largeur + j], table[i * largeur + j + 1]);
      }
    }
    let i = 0;
    let j = 0;
    while (i < n && j < m) {
      if (a[debut + i] === b[debut + j]) { paires.push([debut + i, debut + j]); i += 1; j += 1; }
      else if (table[(i + 1) * largeur + j] >= table[i * largeur + j + 1]) i += 1;
      else j += 1;
    }
  }
  const suffixe = a.length - finA;
  for (let k = 0; k < suffixe; k += 1) paires.push([finA + k, finB + k]);
  return paires;
}

function jetons(texte: string): string[] {
  return texte.match(/\s+|\S+/g) ?? [];
}

export function diffMots(avant: string, apres: string): Mot[] | null {
  const a = jetons(avant);
  const b = jetons(apres);
  const paires = aligner(a, b);
  if (!paires) return null;
  const sortie: Mot[] = [];
  const pousser = (op: OpMot, texte: string) => {
    const dernier = sortie[sortie.length - 1];
    if (dernier && dernier.op === op) dernier.texte += texte;
    else sortie.push({ op, texte });
  };
  let i = 0;
  let j = 0;
  for (const [pi, pj] of paires) {
    while (i < pi) { pousser('-', a[i]); i += 1; }
    while (j < pj) { pousser('+', b[j]); j += 1; }
    pousser('=', a[pi]);
    i += 1;
    j += 1;
  }
  while (i < a.length) { pousser('-', a[i]); i += 1; }
  while (j < b.length) { pousser('+', b[j]); j += 1; }
  return sortie;
}

function similarite(mots: Mot[]): number {
  let communs = 0;
  let avant = 0;
  let apres = 0;
  for (const m of mots) {
    const n = (m.texte.match(/\S+/g) ?? []).length;
    if (m.op === '=') { communs += n; avant += n; apres += n; }
    else if (m.op === '-') avant += n;
    else apres += n;
  }
  const total = avant + apres;
  return total === 0 ? 1 : (2 * communs) / total;
}

const REPERE_NUL: Repere = { nature: null, confiance: null };

function repereChange(r: Unite, a: Unite): UniteDiff['repere'] | undefined {
  const avant = r.repere ?? REPERE_NUL;
  const apres = a.repere ?? REPERE_NUL;
  if (avant.nature === apres.nature && avant.confiance === apres.confiance) return undefined;
  return { avant, apres };
}

function restrictionChange(before: Restriction | undefined, after: Restriction | undefined): { restriction?: Change<Restriction> } {
  if ((before?.audiences ?? null) === (after?.audiences ?? null) && (before?.tlp ?? null) === (after?.tlp ?? null)) return {};
  return { restriction: { before: before ?? null, after: after ?? null } };
}

const addedUnit = (u: Unite): UniteDiff => ({ statut: 'ajoute', type: u.type, apres: u.texte, ...restrictionChange(undefined, u.restriction) });
const removedUnit = (u: Unite): UniteDiff => ({ statut: 'supprime', type: u.type, avant: u.texte, ...restrictionChange(u.restriction, undefined) });
const replacedUnit = (r: Unite, a: Unite): UniteDiff => ({ statut: 'remplace', type: a.type, avant: r.texte, apres: a.texte, ...restrictionChange(r.restriction, a.restriction) });

function tenterPaire(r: Unite, a: Unite): UniteDiff | null {
  if ((a.type === 'blocSource' || a.type === 'blocAnalyse') && r.type === a.type && r.sous !== undefined && r.sous === a.sous) {
    const motsBloc = diffMots(r.texte, a.texte);
    return { statut: 'modifie', type: a.type, avant: r.texte, apres: a.texte, mots: motsBloc ?? [{ op: '-', texte: r.texte }, { op: '+', texte: a.texte }], ...(r.texte === a.texte ? { format: true } : {}), ...restrictionChange(r.restriction, a.restriction) };
  }
  const repere = repereChange(r, a);
  const extra = { ...(repere ? { repere } : {}), ...restrictionChange(r.restriction, a.restriction) };
  if (r.texte === a.texte) {
    return { statut: 'modifie', type: a.type, avant: r.texte, apres: a.texte, mots: [{ op: '=', texte: a.texte }], format: true, ...extra };
  }
  const mots = diffMots(r.texte, a.texte);
  if (mots === null) return replacedUnit(r, a);
  if (similarite(mots) < SEUIL_SIMILARITE) return null;
  return { statut: 'modifie', type: a.type, avant: r.texte, apres: a.texte, mots, ...extra };
}

function resoudreEcart(retires: Unite[], ajoutes: Unite[], sortie: UniteDiff[]): void {
  let curseur = 0;
  for (const r of retires) {
    let paire: UniteDiff | null = null;
    let trouve = -1;
    const limite = Math.min(ajoutes.length, curseur + CANDIDATS_MAX);
    for (let k = curseur; k < limite; k += 1) {
      paire = tenterPaire(r, ajoutes[k]);
      if (paire) { trouve = k; break; }
    }
    if (paire && trouve >= 0) {
      for (let k = curseur; k < trouve; k += 1) sortie.push(addedUnit(ajoutes[k]));
      sortie.push(paire);
      curseur = trouve + 1;
    } else {
      sortie.push(removedUnit(r));
    }
  }
  for (let k = curseur; k < ajoutes.length; k += 1) sortie.push(addedUnit(ajoutes[k]));
}

function diffUnites(avant: Unite[], apres: Unite[]): UniteDiff[] {
  const sortie: UniteDiff[] = [];
  const paires = aligner(avant.map((u) => u.cle), apres.map((u) => u.cle));
  if (paires === null) {
    const commun = Math.min(avant.length, apres.length);
    for (let k = 0; k < commun; k += 1) {
      sortie.push(replacedUnit(avant[k], apres[k]));
    }
    for (let k = commun; k < avant.length; k += 1) sortie.push(removedUnit(avant[k]));
    for (let k = commun; k < apres.length; k += 1) sortie.push(addedUnit(apres[k]));
    return sortie;
  }
  let i = 0;
  let j = 0;
  for (const [pi, pj] of paires) {
    resoudreEcart(avant.slice(i, pi), apres.slice(j, pj), sortie);
    const { restriction } = apres[pj];
    sortie.push({ statut: 'identique', type: apres[pj].type, texte: apres[pj].texte, ...(restriction ? { restriction: { before: restriction, after: restriction } } : {}) });
    i = pi + 1;
    j = pj + 1;
  }
  resoudreEcart(avant.slice(i), apres.slice(j), sortie);
  return sortie;
}

function stringChange(before: unknown, after: unknown): Change<string> | null {
  const a = typeof before === 'string' ? before : null;
  const b = typeof after === 'string' ? after : null;
  return a === b ? null : { before: a, after: b };
}

function sectionsDe(parse: any): Map<string, any[]> {
  const sortie = new Map<string, any[]>();
  for (const entree of Array.isArray(parse?.sections) ? parse.sections : []) {
    if (Array.isArray(entree) && typeof entree[0] === 'string') sortie.set(entree[0], Array.isArray(entree[1]) ? entree[1] : []);
  }
  return sortie;
}

export function diffContenus(contenuAvant: string, contenuApres: string): ResultatDiff {
  budget = { restant: LIMITE_CASES_TOTAL };
  try {
    return diffCalcule(contenuAvant, contenuApres);
  } finally {
    budget = null;
  }
}

function diffCalcule(contenuAvant: string, contenuApres: string): ResultatDiff {
  let unitesTotal = 0;
  let tronque = false;
  const parseAvant = JSON.parse(contenuAvant);
  const parseApres = JSON.parse(contenuApres);
  const avant = sectionsDe(parseAvant);
  const apres = sectionsDe(parseApres);
  const cles = orderSections(readSectionOrder(parseApres?.meta?.section_order), [...apres.keys(), ...[...avant.keys()].filter((c) => !apres.has(c))]);
  const resume: ResumeDiff = { ajoutes: 0, supprimes: 0, modifies: 0, remplaces: 0 };
  const sections: SectionDiff[] = [];
  for (const cle of cles) {
    if (tronque) break;
    const unites = diffUnites(unitesDeSection(avant.get(cle) ?? []), unitesDeSection(apres.get(cle) ?? []));
    unitesTotal += unites.length;
    if (unitesTotal > UNITES_MAX) {
      tronque = true;
      unites.length = Math.max(0, unites.length - (unitesTotal - UNITES_MAX));
    }
    for (const u of unites) {
      if (u.statut === 'ajoute') resume.ajoutes += 1;
      else if (u.statut === 'supprime') resume.supprimes += 1;
      else if (u.statut === 'modifie') resume.modifies += 1;
      else if (u.statut === 'remplace') resume.remplaces += 1;
    }
    const audiences = stringChange(parseAvant?.meta?.audiences?.[cle], parseApres?.meta?.audiences?.[cle]);
    const title = stringChange(parseAvant?.meta?.section_titles?.[cle], parseApres?.meta?.section_titles?.[cle]);
    sections.push({
      cle,
      modifie: audiences !== null || title !== null || unites.some((u) => u.statut !== 'identique'),
      unites,
      ...(audiences ? { audiences } : {}),
      ...(title ? { title } : {}),
    });
  }
  const tlp = stringChange(parseAvant?.meta?.tlp, parseApres?.meta?.tlp);
  const order = stringChange(parseAvant?.meta?.section_order, parseApres?.meta?.section_order);
  const marginsBefore = parseAvant?.meta?.page_margins ?? null;
  const marginsAfter = parseApres?.meta?.page_margins ?? null;
  const marginsChanged = MARGIN_SIDES.some((side) => marginsBefore?.[side] !== marginsAfter?.[side]);
  return {
    sections,
    resume,
    ...(tronque ? { tronque: true } : {}),
    ...(tlp ? { tlp } : {}),
    ...(order ? { section_order: order } : {}),
    ...(marginsChanged ? { page_margins: { before: marginsBefore, after: marginsAfter } } : {}),
  };
}
