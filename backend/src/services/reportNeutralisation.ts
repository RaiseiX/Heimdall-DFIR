import { estTldConnu } from './reportTlds';

const SCHEMA_RE = /^([a-z][a-z0-9+.-]*):\/\//i;
const NOM_NEUTRALISE_RE = /\[\.\][^.]*$/;
const V6_NEUTRALISE_RE = /\[:\][^:]*$/;
const CROCHETS_RE = /^\[(.*)\](:\d*)?$/;

export const FILE_EXTENSIONS = new Set([
  'exe', 'dll', 'ps1', 'psm1', 'txt', 'bat', 'cmd', 'vbs', 'vbe', 'js', 'jse', 'jar', 'sys', 'log', 'ini', 'doc', 'docx', 'docm',
  'xls', 'xlsx', 'xlsm', 'ppt', 'pptx', 'pdf', 'png', 'jpg', 'jpeg', 'gif', 'bmp', 'ico', 'svg', 'zip', 'rar', 'tmp', 'dat', 'bin',
  'lnk', 'msi', 'py', 'sh', 'md', 'json', 'xml', 'csv', 'html', 'htm', 'css', 'tar', 'gz', 'tgz', 'iso', 'dmp', 'evtx', 'reg',
  'cfg', 'conf', 'yml', 'yaml', 'php', 'asp', 'aspx', 'jsp', 'class', 'cab', 'dmg', 'img', 'mp3', 'mp4', 'avi', 'wav', 'ttf',
  'pcap', 'pcapng', 'e01', 'vmem', 'raw', 'mem',
]);

const PTS = '.\\u3002\\uff0e\\uff61\\u2024\\ufe52';
const SEP = `(?:\\[[${PTS}]\\]|[${PTS}])`;
const PTS_CROCHETS_RE = new RegExp(`\\[([${PTS}])\\]`, 'gu');
const PTS_NUS_RE = new RegExp(`[${PTS.slice(1)}]`, 'gu');
const LAB = '[\\p{L}\\p{N}\\p{M}-]+';
const NOM_RE = new RegExp(`^${LAB}(?:${SEP}${LAB})*`, 'u');
const SEP_RE = new RegExp(SEP, 'gu');
const URL_RE = new RegExp(
  '(?<![\\p{L}\\p{N}])(?:h(?:tt|xx)ps?|ftps?|sftp)(?::\\/\\/|\\[:\\/\\/\\]|\\[:\\]\\/\\/)[^\\s"\'<>]+',
  'giu',
);
const SCHEMA_URL_RE = /^(h(?:tt|xx)ps?|ftps?|sftp)(:\/\/|\[:\/\/\]|\[:\]\/\/)/i;
const EMAIL_RE = new RegExp(
  `(?<![\\p{L}\\p{N}._%+-])[\\p{L}\\p{N}._%+-]+(?:@|\\[@\\])(${LAB}(?:${SEP}${LAB})+)(?![\\p{L}\\p{N}\\p{M}-])`,
  'gu',
);
const V6_CANDIDAT_RE = /(?<![0-9A-Za-z:.])(?:[0-9A-Fa-f:.]|\[:\])+(?![0-9A-Za-z:])/g;
const V6_PREFIXE_RE = /^(?:[0-9A-Fa-f:.]|\[:\])+/;
const V4_RE = new RegExp(
  `(?<![\\p{L}\\p{N}_.])\\d{1,3}(?:${SEP}\\d{1,3}){3}(?![\\p{L}\\p{N}_]|${SEP}\\d)`,
  'gu',
);
const DOMAINE_RE = new RegExp(
  `(?<![\\p{L}\\p{N}\\p{M}_.@-])${LAB}(?:${SEP}${LAB})+(?![\\p{L}\\p{N}\\p{M}_@-])`,
  'gu',
);
const TLD_RE = /^(?:[\p{L}\p{M}]{2,}|xn--[a-z0-9-]+)$/iu;
export const INVISIBLES_RE = /[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\u3164\ufeff\uffa0]/;
const REFANGER_POINTS_RE = new RegExp(`\\[([${PTS}])\\]|\\(([${PTS}])\\)|\\(dot\\)|\\[dot\\]`, 'giu');
const SCHEMA_STICKY_RE = new RegExp(SCHEMA_URL_RE.source.slice(1), 'iy');
const SCHEMA_IMBRIQUE_RE = new RegExp(
  '(?<![\\p{L}\\p{N}])(?:h(?:tt|xx)ps?|ftps?|sftp)(?::\\/\\/|\\[:\\/\\/\\]|\\[:\\]\\/\\/)',
  'giu',
);
const SCHEMA_DANS_SUITE_RE = /[a-z][a-z0-9+.-]*:\/\//i;
const FIN_AUTORITE_RE = /[/?#\\]/;

export interface Edition {
  index: number;
  longueur: number;
  remplacement: string;
}

export interface Indicateur {
  debut: number;
  fin: number;
  type: 'url' | 'email' | 'ip' | 'domain';
  valeur: string;
}

export interface Confiance {
  domaines: string[];
  plages: string[];
}

export interface ErreurConfiance {
  chemin: string;
  message: string;
}

export interface OptionsNeutralisation {
  confiance?: Confiance;
}

function dernier(texte: string, car: string, remplacement: string): string {
  const i = texte.lastIndexOf(car);
  return i < 0 ? texte : texte.slice(0, i) + remplacement + texte.slice(i + 1);
}

function neutraliserNom(nom: string): string {
  return NOM_NEUTRALISE_RE.test(nom) ? nom : dernier(nom, '.', '[.]');
}

function neutraliserV6(adresse: string): string {
  return V6_NEUTRALISE_RE.test(adresse) ? adresse : dernier(adresse, ':', '[:]');
}

function neutraliserHote(hote: string): string {
  const crochets = CROCHETS_RE.exec(hote);
  if (crochets) return `[${neutraliserV6(crochets[1])}]${crochets[2] ?? ''}`;
  const deuxPoints = hote.split(':').length - 1;
  if (deuxPoints === 0) return neutraliserNom(hote);
  if (deuxPoints === 1) {
    const i = hote.indexOf(':');
    return neutraliserNom(hote.slice(0, i)) + hote.slice(i);
  }
  return neutraliserV6(hote);
}

function neutraliserUrl(valeur: string): string {
  const m = SCHEMA_RE.exec(valeur);
  let prefixe = '';
  let reste = valeur;
  if (m) {
    let schema = m[1];
    const bas = schema.toLowerCase();
    if (bas === 'http' || bas === 'https') schema = 'hxx' + bas.slice(3);
    prefixe = `${schema}://`;
    reste = valeur.slice(m[0].length);
  }
  const fin = reste.search(FIN_AUTORITE_RE);
  const autorite = fin < 0 ? reste : reste.slice(0, fin);
  const suite = fin < 0 ? '' : reste.slice(fin);
  const arobase = autorite.lastIndexOf('@');
  const identite = arobase < 0 ? '' : autorite.slice(0, arobase + 1);
  const hote = arobase < 0 ? autorite : autorite.slice(arobase + 1);
  return `${prefixe}${identite}${neutraliserHote(hote)}${suite}`;
}

function neutraliserEmail(valeur: string): string {
  const i = valeur.lastIndexOf('@');
  return i < 0 ? valeur : valeur.slice(0, i + 1) + neutraliserNom(valeur.slice(i + 1));
}

export function neutraliserValeur(type: string, valeur: unknown): string {
  const texte = valeur === undefined || valeur === null ? '' : String(valeur);
  switch (type) {
    case 'ip':
      return neutraliserHote(texte);
    case 'domain':
      return neutraliserNom(texte);
    case 'url':
      return neutraliserUrl(texte);
    case 'email':
      return neutraliserEmail(texte);
    default:
      return texte;
  }
}

export function neutraliserIoc(type: string, valeur: unknown): string {
  return neutraliserValeur(type, valeur);
}

function isValidIpv4(valeur: string): boolean {
  const parts = valeur.split('.');
  return parts.length === 4 && parts.every(p => /^\d{1,3}$/.test(p) && Number(p) <= 255);
}

function isValidIpv6(valeur: string): boolean {
  if (!/^[0-9a-fA-F:.]+$/.test(valeur) || valeur.includes(':::') || !valeur.includes(':')) return false;
  let v = valeur;
  const i = v.lastIndexOf(':');
  const queue = v.slice(i + 1);
  if (queue.includes('.')) {
    if (!isValidIpv4(queue)) return false;
    v = v.slice(0, i + 1) + '0:0';
  }
  const halves = v.split('::');
  if (halves.length > 2) return false;
  const groups = (h: string) => (h === '' ? [] : h.split(':'));
  const left = groups(halves[0]);
  const right = halves.length === 2 ? groups(halves[1]) : [];
  const all = [...left, ...right];
  if (!all.every(g => /^[0-9a-fA-F]{1,4}$/.test(g))) return false;
  if (halves.length === 1) return left.length === 8;
  return all.length <= 7 && v !== '::';
}

function editionsNom(h: string, base: number): Edition[] {
  const m = NOM_RE.exec(h);
  if (!m) return [];
  const nom = m[0];
  let dern: { i: number; s: string } | null = null;
  SEP_RE.lastIndex = 0;
  let r: RegExpExecArray | null;
  while ((r = SEP_RE.exec(nom))) dern = { i: r.index, s: r[0] };
  if (!dern || dern.s.length > 1) return [];
  return [{ index: base + dern.i, longueur: 1, remplacement: `[${dern.s}]` }];
}

function editionsV6(v6: string, base: number): Edition[] {
  if (v6.includes('[:]')) return [];
  const i = v6.lastIndexOf(':');
  return i < 0 ? [] : [{ index: base + i, longueur: 1, remplacement: '[:]' }];
}

function editionsHote(h: string, base: number): Edition[] {
  const crochets = CROCHETS_RE.exec(h);
  if (crochets) return editionsV6(crochets[1], base + 1);
  const sans = h.split('[:]').join('');
  if (sans.split(':').length - 1 >= 2) {
    const m = V6_PREFIXE_RE.exec(h);
    return m ? editionsV6(m[0].replace(/\.+$/, ''), base) : [];
  }
  return editionsNom(h, base);
}

function rogner(s: string): number {
  let ouvrantes = 0;
  let fermantes = 0;
  let ouvrantesC = 0;
  let fermantesC = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 40) ouvrantes++;
    else if (c === 41) fermantes++;
    else if (c === 91) ouvrantesC++;
    else if (c === 93) fermantesC++;
  }
  let fin = s.length;
  while (fin > 0) {
    const c = s[fin - 1];
    if ('.,;:!?\'"'.includes(c)) fin--;
    else if (c === ')' && ouvrantes < fermantes) {
      fermantes--;
      fin--;
    } else if (c === ']' && ouvrantesC < fermantesC) {
      fermantesC--;
      fin--;
    } else break;
  }
  return fin;
}

function editionsSchema(u: string, pos: number, debut: number): { editions: Edition[]; suite: number } | null {
  SCHEMA_STICKY_RE.lastIndex = pos;
  const m = SCHEMA_STICKY_RE.exec(u);
  if (!m) return null;
  const editions: Edition[] = [];
  if (/^htt/i.test(m[1])) {
    for (const k of [1, 2]) {
      editions.push({ index: debut + pos + k, longueur: 1, remplacement: u[pos + k] === 'T' ? 'X' : 'x' });
    }
  }
  const origine = pos + m[0].length;
  let fin = origine;
  while (fin < u.length && !FIN_AUTORITE_RE.test(u[fin])) fin++;
  const autorite = u.slice(origine, fin);
  const arobase = autorite.lastIndexOf('@');
  const hote = arobase < 0 ? autorite : autorite.slice(arobase + 1);
  const base = debut + origine + arobase + 1;
  return { editions: editions.concat(editionsHote(hote, base)), suite: fin };
}

function editionsUrl(u: string, debut: number): Edition[] {
  const premier = editionsSchema(u, 0, debut);
  if (!premier) return [];
  const editions = premier.editions;
  SCHEMA_IMBRIQUE_RE.lastIndex = premier.suite;
  let m: RegExpExecArray | null;
  while ((m = SCHEMA_IMBRIQUE_RE.exec(u))) {
    const suivant = editionsSchema(u, m.index, debut);
    if (!suivant) continue;
    for (const e of suivant.editions) editions.push(e);
    SCHEMA_IMBRIQUE_RE.lastIndex = Math.max(suivant.suite, m.index + m[0].length);
  }
  return editions;
}

interface Trouve {
  debut: number;
  fin: number;
  type: Indicateur['type'];
  editions: Edition[];
}

function tldPunycode(tld: string): string {
  if (/^[\x00-\x7f]*$/.test(tld)) return tld.toLowerCase();
  try {
    return (new URL(`http://x.${tld}`).hostname.split('.').pop() as string).toLowerCase();
  } catch {
    return '';
  }
}

function normaliser(texte: string): { t: string; map: number[] } {
  let t = '';
  const map: number[] = [];
  for (let i = 0; i < texte.length; i++) {
    if (INVISIBLES_RE.test(texte[i])) continue;
    t += texte[i];
    map.push(i);
  }
  return { t, map };
}

function detecter(t: string): Trouve[] {
  const trouves: Trouve[] = [];
  const libre = (debut: number, fin: number) => !trouves.some(c => debut < c.fin && fin > c.debut);
  const dernierLabel = (hote: string) => hote.split(new RegExp(SEP, 'u')).pop() as string;

  URL_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = URL_RE.exec(t))) {
    const fin = m.index + rogner(m[0]);
    const u = t.slice(m.index, fin);
    if (!SCHEMA_URL_RE.test(u) || SCHEMA_URL_RE.exec(u)![0].length >= u.length) continue;
    if (libre(m.index, fin)) trouves.push({ debut: m.index, fin, type: 'url', editions: editionsUrl(u, m.index) });
  }

  EMAIL_RE.lastIndex = 0;
  while ((m = EMAIL_RE.exec(t))) {
    const hote = m[1];
    if (!TLD_RE.test(dernierLabel(hote))) continue;
    const fin = m.index + m[0].length;
    if (!libre(m.index, fin)) continue;
    trouves.push({ debut: m.index, fin, type: 'email', editions: editionsNom(hote, fin - hote.length) });
  }

  V6_CANDIDAT_RE.lastIndex = 0;
  while ((m = V6_CANDIDAT_RE.exec(t))) {
    const brut = m[0].replace(/\.+$/, '');
    if (!brut.includes(':') || !isValidIpv6(brut.split('[:]').join(':'))) continue;
    const fin = m.index + brut.length;
    if (libre(m.index, fin)) trouves.push({ debut: m.index, fin, type: 'ip', editions: editionsV6(brut, m.index) });
  }

  V4_RE.lastIndex = 0;
  while ((m = V4_RE.exec(t))) {
    const plain = m[0].replace(PTS_CROCHETS_RE, '.').replace(PTS_NUS_RE, '.');
    if (!isValidIpv4(plain)) continue;
    const fin = m.index + m[0].length;
    if (libre(m.index, fin)) trouves.push({ debut: m.index, fin, type: 'ip', editions: editionsNom(m[0], m.index) });
  }

  DOMAINE_RE.lastIndex = 0;
  while ((m = DOMAINE_RE.exec(t))) {
    const tld = dernierLabel(m[0]);
    if (!TLD_RE.test(tld) || FILE_EXTENSIONS.has(tld.toLowerCase()) || !estTldConnu(tldPunycode(tld))) continue;
    const fin = m.index + m[0].length;
    if (libre(m.index, fin)) trouves.push({ debut: m.index, fin, type: 'domain', editions: editionsNom(m[0], m.index) });
  }

  return trouves.sort((a, b) => a.debut - b.debut);
}

function analyser(texte: string, options?: OptionsNeutralisation) {
  const { t, map } = normaliser(texte);
  const confiance = options && options.confiance;
  const trouves = detecter(t).filter(
    f => !confiance || !estDeConfiance(f.type, t.slice(f.debut, f.fin), confiance),
  );
  return { t, map, trouves };
}

export function trouverIndicateurs(texte: string, options?: OptionsNeutralisation): Indicateur[] {
  const { t, map, trouves } = analyser(String(texte ?? ''), options);
  return trouves.map(f => ({
    debut: map[f.debut],
    fin: map[f.fin - 1] + 1,
    type: f.type,
    valeur: t.slice(f.debut, f.fin),
  }));
}

export function editionsNeutralisation(texte: string, options?: OptionsNeutralisation): Edition[] {
  const { map, trouves } = analyser(String(texte ?? ''), options);
  const editions: Edition[] = [];
  for (const f of trouves) {
    for (const e of f.editions) editions.push({ index: map[e.index], longueur: e.longueur, remplacement: e.remplacement });
  }
  return editions.sort((a, b) => a.index - b.index);
}

export function neutraliserTexte(texte: string, options?: OptionsNeutralisation): string {
  const source = String(texte ?? '');
  const editions = editionsNeutralisation(source, options);
  let sortie = source;
  for (let i = editions.length - 1; i >= 0; i--) {
    const e = editions[i];
    sortie = sortie.slice(0, e.index) + e.remplacement + sortie.slice(e.index + e.longueur);
  }
  return sortie;
}

interface IpAnalysee {
  v: 4 | 6;
  mots: number[];
}

function analyserIp(texte: string): IpAnalysee | null {
  if (isValidIpv4(texte)) return { v: 4, mots: texte.split('.').map(Number) };
  if (!isValidIpv6(texte)) return null;
  let v = texte.toLowerCase();
  const i = v.lastIndexOf(':');
  const queue = v.slice(i + 1);
  if (queue.includes('.')) {
    const o = queue.split('.').map(Number);
    v = v.slice(0, i + 1) + ((o[0] << 8) | o[1]).toString(16) + ':' + ((o[2] << 8) | o[3]).toString(16);
  }
  const moities = v.split('::');
  const groupes = (h: string) => (h === '' ? [] : h.split(':').map(g => parseInt(g, 16)));
  const gauche = groupes(moities[0]);
  const droite = moities.length === 2 ? groupes(moities[1]) : [];
  const zeros = new Array(8 - gauche.length - droite.length).fill(0);
  return { v: 6, mots: [...gauche, ...zeros, ...droite] };
}

function masquer(ip: IpAnalysee, prefixe: number): number[] {
  const taille = ip.v === 4 ? 8 : 16;
  const plein = (1 << taille) - 1;
  return ip.mots.map((w, i) => {
    const restant = prefixe - i * taille;
    if (restant >= taille) return w;
    if (restant <= 0) return 0;
    return w & ((plein << (taille - restant)) & plein);
  });
}

function formaterIp(ip: IpAnalysee): string {
  if (ip.v === 4) return ip.mots.join('.');
  let meilleur = { debut: -1, longueur: 0 };
  let courant = { debut: -1, longueur: 0 };
  ip.mots.forEach((w, i) => {
    if (w === 0) {
      if (courant.longueur === 0) courant = { debut: i, longueur: 0 };
      courant.longueur++;
      if (courant.longueur > meilleur.longueur) meilleur = { ...courant };
    } else {
      courant = { debut: -1, longueur: 0 };
    }
  });
  const hex = ip.mots.map(w => w.toString(16));
  if (meilleur.longueur < 2) return hex.join(':');
  const avant = hex.slice(0, meilleur.debut).join(':');
  const apres = hex.slice(meilleur.debut + meilleur.longueur).join(':');
  return `${avant}::${apres}`;
}

function normaliserForme(texte: string): string {
  return texte
    .replace(PTS_CROCHETS_RE, '.')
    .replace(/\[:\/\/\]/g, '://')
    .replace(/\[:\]/g, ':')
    .replace(/\[@\]/g, '@')
    .replace(/^hxx(ps?)(?=:)/i, 'htt$1');
}

function nomCanonique(texte: string): string | null {
  const brut = texte.trim();
  if (!brut || brut.length > 253 || /[\s*/:@\\?#%[\]]/.test(brut)) return null;
  let hostname: string;
  try {
    hostname = new URL(`http://${brut}`).hostname;
  } catch {
    return null;
  }
  hostname = hostname.replace(/\.+$/, '').toLowerCase();
  const labels = hostname.split('.');
  if (labels.length < 2 || labels.some(l => !l || l.length > 63)) return null;
  if (!/^(?:[a-z]{2,}|xn--[a-z0-9-]+)$/.test(labels[labels.length - 1])) return null;
  return hostname;
}

function hoteDe(valeur: string): { ip: IpAnalysee | null; nom: string | null } | null {
  let h = normaliserForme(valeur.trim());
  h = h.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '');
  const fin = h.search(/[/?#]/);
  if (fin >= 0) {
    if (SCHEMA_DANS_SUITE_RE.test(h.slice(fin))) return null;
    h = h.slice(0, fin);
  }
  if (h.includes('\\')) return null;
  const arobase = h.lastIndexOf('@');
  if (arobase >= 0) h = h.slice(arobase + 1);
  const crochets = CROCHETS_RE.exec(h);
  if (crochets) h = crochets[1];
  else if (h.split(':').length - 1 === 1) h = h.slice(0, h.indexOf(':'));
  if (!h) return null;
  const ip = analyserIp(h);
  if (ip) return { ip, nom: null };
  return { ip: null, nom: nomCanonique(h) };
}

function canoniqueDomaine(brut: string): string | null {
  return nomCanonique(brut);
}

function canoniquePlage(brut: string): string | null {
  const [adresse, longueurTexte, ...autres] = brut.trim().split('/');
  if (autres.length > 0) return null;
  const ip = analyserIp(adresse);
  if (!ip) return null;
  const maxi = ip.v === 4 ? 32 : 128;
  const mini = ip.v === 4 ? 8 : 16;
  let n = maxi;
  if (longueurTexte !== undefined) {
    if (!/^\d{1,3}$/.test(longueurTexte)) return null;
    n = Number(longueurTexte);
  }
  if (n < mini || n > maxi) return null;
  return `${formaterIp({ v: ip.v, mots: masquer(ip, n) })}/${n}`;
}

export function normaliserConfiance(brut: unknown):
  | Confiance
  | { erreurs: ErreurConfiance[] } {
  const source = (brut && typeof brut === 'object' ? brut : {}) as Record<string, unknown>;
  const erreurs: ErreurConfiance[] = [];
  const lire = (cle: string): unknown[] => {
    const v = source[cle];
    if (v === undefined || v === null) return [];
    if (!Array.isArray(v)) {
      erreurs.push({ chemin: cle, message: 'liste attendue' });
      return [];
    }
    if (v.length > 200) {
      erreurs.push({ chemin: cle, message: '200 entrees maximum' });
      return [];
    }
    return v;
  };
  const domaines = new Set<string>();
  lire('domaines').forEach((e, i) => {
    const c = typeof e === 'string' ? canoniqueDomaine(e) : null;
    if (c) domaines.add(c);
    else erreurs.push({ chemin: `domaines[${i}]`, message: 'domaine invalide ou trop large' });
  });
  const plages = new Set<string>();
  lire('plages').forEach((e, i) => {
    const c = typeof e === 'string' ? canoniquePlage(e) : null;
    if (c) plages.add(c);
    else erreurs.push({ chemin: `plages[${i}]`, message: 'plage invalide ou trop large' });
  });
  if (erreurs.length) return { erreurs };
  return { domaines: [...domaines].sort(), plages: [...plages].sort() };
}

export function estDeConfiance(type: string, valeur: unknown, confiance?: Confiance | null): boolean {
  if (!confiance || !['ip', 'domain', 'url', 'email'].includes(type)) return false;
  const hote = hoteDe(valeur === undefined || valeur === null ? '' : String(valeur));
  if (!hote) return false;
  if (hote.ip) {
    const ip = hote.ip;
    return (confiance.plages || []).some(p => {
      const [adresse, n] = p.split('/');
      const plage = analyserIp(adresse);
      if (!plage || plage.v !== ip.v) return false;
      const a = masquer(ip, Number(n));
      const b = masquer(plage, Number(n));
      return a.every((w, i) => w === b[i]);
    });
  }
  const nom = hote.nom;
  if (!nom) return false;
  return (confiance.domaines || []).some(d => nom === d || nom.endsWith(`.${d}`));
}

export function refanger(texte: string): string {
  return String(texte ?? '')
    .replace(REFANGER_POINTS_RE, (m, a, b) => a || b || '.')
    .replace(/\[@\]|\(at\)|\[at\]/gi, '@')
    .replace(/\[:\/\/\]/g, '://')
    .replace(/\[:\]/g, ':')
    .replace(/\bhxx(ps?)(?=:)/gi, m => m.replace(/xx/i, x => x.replace(/x/g, 't').replace(/X/g, 'T')));
}
