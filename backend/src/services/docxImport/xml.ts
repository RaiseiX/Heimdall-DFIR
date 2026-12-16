import { XMLParser, XMLValidator } from 'fast-xml-parser';
import { ErreurDocx, invalide } from './erreurs';

export type Noeud = Record<string, any>;

export const PROFONDEUR_XML_MAX = 256;
export const NOEUDS_MAX = 400000;
export const NOEUDS_PARSES_MAX = 200000;

const RE_DTD = /<!\s*(?:doctype|entity)/i;

const analyseur = new XMLParser({
  preserveOrder: true,
  ignoreAttributes: false,
  attributeNamePrefix: '@_',
  allowBooleanAttributes: false,
  processEntities: false,
  htmlEntities: false,
  trimValues: false,
  parseTagValue: false,
  parseAttributeValue: false,
  removeNSPrefix: false,
  maxNestedTags: PROFONDEUR_XML_MAX,
  strictReservedNames: true,
  onDangerousProperty: (nom: string) => {
    throw invalide(`Nom d'element refuse: ${String(nom).slice(0, 40)}`);
  },
} as any);

export function decoderXml(octets: Buffer): string {
  if (!Buffer.isBuffer(octets) || octets.length === 0) throw invalide();
  const [a, b, c, d] = [octets[0], octets[1], octets[2], octets[3]];
  if ((a === 0xff && b === 0xfe && c === 0 && d === 0) || (a === 0 && b === 0 && c === 0xfe && d === 0xff)) throw invalide('Encodage non pris en charge');
  if (a === 0xff && b === 0xfe) return octets.subarray(2).toString('utf16le');
  if (a === 0xfe && b === 0xff) {
    const permute = Buffer.from(octets.subarray(2));
    if (permute.length % 2 !== 0) throw invalide();
    permute.swap16();
    return permute.toString('utf16le');
  }
  if (a === 0x3c && b === 0x00 && octets.length % 2 === 0) return octets.toString('utf16le');
  if (a === 0x00 && b === 0x3c && octets.length % 2 === 0) {
    const permute = Buffer.from(octets);
    permute.swap16();
    return permute.toString('utf16le');
  }
  if (a === 0xef && b === 0xbb && c === 0xbf) return octets.subarray(3).toString('utf8');
  return octets.toString('utf8');
}

export function verifierSansDtd(octets: Buffer): string {
  const brut = octets.toString('latin1').replace(/\u0000/g, '');
  const texte = decoderXml(octets);
  if (RE_DTD.test(brut) || RE_DTD.test(texte)) throw new ErreurDocx('docx_dtd', 'DTD et entites refusees');
  if (texte.includes('\u0000')) throw invalide();
  return texte;
}

export function analyserTexteXml(texte: string): Noeud[] {
  let balises = 0;
  for (let i = texte.indexOf('<'); i !== -1; i = texte.indexOf('<', i + 1)) {
    balises += 1;
    if (balises > NOEUDS_PARSES_MAX) throw invalide('Document trop complexe');
  }
  try {
    if (XMLValidator.validate(texte) !== true) throw invalide();
    const arbre = analyseur.parse(texte);
    if (!Array.isArray(arbre)) throw invalide();
    return arbre as Noeud[];
  } catch (err) {
    if (err instanceof ErreurDocx) throw err;
    throw invalide();
  }
}

export function analyserXml(octets: Buffer): Noeud[] {
  return analyserTexteXml(verifierSansDtd(octets));
}

export function nomNoeud(n: Noeud): string | null {
  if (!n || typeof n !== 'object') return null;
  for (const k of Object.keys(n)) if (k !== ':@') return k;
  return null;
}

export function enfantsNoeud(n: Noeud): Noeud[] {
  const nom = nomNoeud(n);
  if (nom === null || nom === '#text') return [];
  const v = n[nom];
  return Array.isArray(v) ? v : [];
}

export function attrNoeud(n: Noeud, nom: string): string | undefined {
  const a = n?.[':@'];
  if (!a || typeof a !== 'object') return undefined;
  const cle = `@_${nom}`;
  if (!Object.prototype.hasOwnProperty.call(a, cle)) return undefined;
  const v = a[cle];
  return typeof v === 'string' ? v : undefined;
}

export function texteNoeud(n: Noeud): string {
  let sortie = '';
  for (const e of enfantsNoeud(n)) {
    if (typeof e?.['#text'] === 'string') sortie += e['#text'];
  }
  return sortie;
}

export function enfantsNommes(n: Noeud, nom: string): Noeud[] {
  return enfantsNoeud(n).filter((e) => nomNoeud(e) === nom);
}

export function premierEnfant(n: Noeud, nom: string): Noeud | null {
  return enfantsNommes(n, nom)[0] ?? null;
}

export function racine(arbre: Noeud[], nom: string): Noeud | null {
  for (const n of arbre) if (nomNoeud(n) === nom) return n;
  return null;
}

export function descendants(depart: Noeud[], visiteur: (n: Noeud) => void, budget = NOEUDS_MAX): void {
  const pile: Noeud[] = [];
  for (let i = depart.length - 1; i >= 0; i -= 1) pile.push(depart[i]);
  let vus = 0;
  while (pile.length > 0) {
    const n = pile.pop() as Noeud;
    vus += 1;
    if (vus > budget) throw invalide('Document trop complexe');
    visiteur(n);
    const e = enfantsNoeud(n);
    for (let i = e.length - 1; i >= 0; i -= 1) pile.push(e[i]);
  }
}

const ENTITES: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };

export function decoderEntites(s: string): string {
  return s.replace(/&(#x[0-9a-fA-F]{1,6}|#[0-9]{1,7}|amp|lt|gt|quot|apos);/g, (m, e: string) => {
    if (e[0] !== '#') return ENTITES[e];
    const n = e[1] === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
    if (!Number.isInteger(n) || n < 0x20 || n > 0x10ffff || (n >= 0xd800 && n <= 0xdfff)) return '';
    return String.fromCodePoint(n);
  });
}
