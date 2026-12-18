import fs from 'fs';
import path from 'path';
import crypto from 'crypto';

export type VarianteChasse = 'normal' | 'gras' | 'italique' | 'grasItalique';
export type ClassePolice = 'sans' | 'serif' | 'mono';

export interface PoliceCatalogue {
  famille: string;
  classe: ClassePolice;
  fichiers: Record<VarianteChasse, string>;
}

export const VARIANTES: readonly VarianteChasse[] = ['normal', 'gras', 'italique', 'grasItalique'];

export const DOSSIER_POLICES = path.resolve(__dirname, '..', '..', 'assets', 'fonts');

const famille = (prefixe: string): Record<VarianteChasse, string> => ({
  normal: `${prefixe}-Regular.ttf`,
  gras: `${prefixe}-Bold.ttf`,
  italique: `${prefixe}-Italic.ttf`,
  grasItalique: `${prefixe}-BoldItalic.ttf`,
});

export const POLICES: Readonly<Record<string, PoliceCatalogue>> = Object.freeze({
  'liberation-sans': { famille: 'Liberation Sans', classe: 'sans', fichiers: famille('LiberationSans') },
  'liberation-serif': { famille: 'Liberation Serif', classe: 'serif', fichiers: famille('LiberationSerif') },
  'carlito': { famille: 'Carlito', classe: 'sans', fichiers: famille('Carlito') },
  'caladea': { famille: 'Caladea', classe: 'serif', fichiers: famille('Caladea') },
  'inter': { famille: 'Inter', classe: 'sans', fichiers: famille('Inter') },
  'source-serif-4': { famille: 'Source Serif 4', classe: 'serif', fichiers: famille('SourceSerif4') },
  'ibm-plex-sans': { famille: 'IBM Plex Sans', classe: 'sans', fichiers: famille('IBMPlexSans') },
  'ibm-plex-mono': { famille: 'IBM Plex Mono', classe: 'mono', fichiers: famille('IBMPlexMono') },
  'noto-sans': { famille: 'Noto Sans', classe: 'sans', fichiers: famille('NotoSans') },
  'merriweather': { famille: 'Merriweather', classe: 'serif', fichiers: famille('Merriweather') },
});

const FICHIERS_AUTORISES: ReadonlySet<string> = new Set(
  Object.values(POLICES).flatMap((p) => Object.values(p.fichiers)),
);

const aPolice = (cle: unknown): cle is string =>
  typeof cle === 'string' && Object.prototype.hasOwnProperty.call(POLICES, cle);

export function nomPdf(cle: string, variante: VarianteChasse): string {
  return `${cle}:${variante}`;
}

export function fichierPolice(nom: unknown): string | null {
  if (typeof nom !== 'string' || !FICHIERS_AUTORISES.has(nom)) return null;
  return path.join(DOSSIER_POLICES, nom);
}

let sommes: Map<string, string> | null = null;

function lireSommes(): Map<string, string> {
  if (sommes) return sommes;
  const lignes = fs.readFileSync(path.join(DOSSIER_POLICES, 'SHA256SUMS'), 'utf8').split('\n');
  const m = new Map<string, string>();
  for (const l of lignes) {
    const r = /^([0-9a-f]{64}) [ *]?(\S+)$/.exec(l.trim());
    if (r && FICHIERS_AUTORISES.has(r[2])) m.set(r[2], r[1]);
  }
  sommes = m;
  return m;
}

export function empreintePolice(nom: unknown): string | null {
  if (typeof nom !== 'string' || !FICHIERS_AUTORISES.has(nom)) return null;
  return lireSommes().get(nom) ?? null;
}

export function empreintesPolice(cle: string): Record<VarianteChasse, string> {
  if (!aPolice(cle)) throw new Error('police inconnue');
  const sortie = {} as Record<VarianteChasse, string>;
  for (const v of VARIANTES) sortie[v] = empreintePolice(POLICES[cle].fichiers[v]) as string;
  return sortie;
}

export async function lirePoliceVerifiee(nom: unknown): Promise<Buffer | null> {
  const chemin = fichierPolice(nom);
  if (!chemin) return null;
  const octets = await fs.promises.readFile(chemin);
  const attendu = empreintePolice(nom);
  if (!attendu || crypto.createHash('sha256').update(octets).digest('hex') !== attendu) throw new Error('police_alteree');
  return octets;
}

const verifiees = new Map<string, Buffer>();

function policeVerifieeSync(nom: string): Buffer {
  const connue = verifiees.get(nom);
  if (connue) return connue;
  const octets = fs.readFileSync(path.join(DOSSIER_POLICES, nom));
  if (crypto.createHash('sha256').update(octets).digest('hex') !== empreintePolice(nom)) throw new Error('police_alteree');
  verifiees.set(nom, octets);
  return octets;
}

const enregistrees = new WeakMap<object, Set<string>>();

export function enregistrerPolices(doc: any, cles: readonly string[]): void {
  for (const cle of cles) {
    if (!aPolice(cle)) throw new Error('police inconnue');
  }
  let deja = enregistrees.get(doc);
  if (!deja) {
    deja = new Set();
    enregistrees.set(doc, deja);
  }
  const aEnregistrer = cles.filter((cle) => !deja!.has(cle));
  const octets = aEnregistrer.map((cle) => VARIANTES.map((v) => policeVerifieeSync(POLICES[cle].fichiers[v])));
  aEnregistrer.forEach((cle, i) => {
    VARIANTES.forEach((v, j) => doc.registerFont(nomPdf(cle, v), octets[i][j]));
    deja!.add(cle);
  });
}
