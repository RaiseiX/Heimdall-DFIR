import yauzl from 'yauzl';
import { ErreurDocx, invalide } from './erreurs';
import { ErreurModeleStore } from '../reportTemplatesStore';

export interface Bornes {
  entreesMax: number;
  totalOctetsMax: number;
  partieOctetsMax: number;
  petitePartieOctetsMax: number;
  imageOctetsMax: number;
  ratioMax: number;
  ratioSeuilOctets: number;
}

export const BORNES: Readonly<Bornes> = Object.freeze({
  entreesMax: 2000,
  totalOctetsMax: 100 * 1024 * 1024,
  partieOctetsMax: 8 * 1024 * 1024,
  petitePartieOctetsMax: 2 * 1024 * 1024,
  imageOctetsMax: 2 * 1024 * 1024,
  ratioMax: 200,
  ratioSeuilOctets: 1024 * 1024,
});

const RE_PARTIE_XML = /^(?:\[Content_Types\]\.xml|word\/document\.xml|word\/styles\.xml|word\/theme\/theme1\.xml|word\/_rels\/document\.xml\.rels|word\/(?:header|footer)\d{0,4}\.xml|word\/_rels\/(?:header|footer)\d{0,4}\.xml\.rels)$/;
const RE_MEDIA = /^word\/media\/[^/]{1,120}$/;
const RE_ERREUR_CHEMIN = /absolute path|relative path|invalid characters in fileName/i;

export interface ArchiveDocx {
  entrees: number;
  noms: ReadonlySet<string>;
  objetsIncorpores: boolean;
  tailleDeclaree(nom: string): number | null;
  lire(nom: string): Promise<Buffer | null>;
  lireMedia(nom: string): Promise<Buffer | null>;
  fermer(): void;
}

function nomDangereux(nom: string): boolean {
  if (nom.includes('\u0000') || nom.includes('\\') || nom.startsWith('/') || /^[a-zA-Z]:/.test(nom)) return true;
  return nom.split('/').includes('..');
}

function ouvrirZip(octets: Buffer): Promise<yauzl.ZipFile> {
  return new Promise((resolve, reject) => {
    yauzl.fromBuffer(octets, { lazyEntries: true, validateEntrySizes: true, strictFileNames: true, decodeStrings: true }, (err, zip) => {
      if (err || !zip) {
        reject(err && RE_ERREUR_CHEMIN.test(err.message) ? new ErreurDocx('docx_chemin', 'Chemin refuse dans l\'archive') : invalide());
        return;
      }
      resolve(zip);
    });
  });
}

export interface FiltreListeBlanche {
  accepte(nom: string): boolean;
  plafond(nom: string): number;
}

export interface ArchiveListeBlanche {
  entrees: number;
  noms: ReadonlySet<string>;
  lire(nom: string): Promise<Buffer | null>;
  fermer(): void;
}

interface Listage { entrees: Map<string, yauzl.Entry>; objetsIncorpores: boolean }

const RE_INCORPORE = /^word\/(?:embeddings|activeX)\/|(?:^|\/)oleObject[^/]*$/i;

function listerEntrees(zip: yauzl.ZipFile, bornes: Bornes, filtre?: FiltreListeBlanche): Promise<Listage> {
  return new Promise((resolve, reject) => {
    const entrees = new Map<string, yauzl.Entry>();
    let lues = 0;
    let macros = false;
    let incorpores = false;
    let fini = false;
    const echouer = (e: Error) => {
      if (fini) return;
      fini = true;
      reject(e);
    };
    zip.on('error', (e) => echouer(RE_ERREUR_CHEMIN.test(e.message) ? new ErreurDocx('docx_chemin', 'Chemin refuse dans l\'archive') : invalide()));
    zip.on('end', () => {
      if (fini) return;
      fini = true;
      if (macros) reject(new ErreurDocx('docx_macros', 'Document avec macros refuse'));
      else resolve({ entrees, objetsIncorpores: incorpores });
    });
    zip.on('entry', (entry: yauzl.Entry) => {
      lues += 1;
      if (lues > bornes.entreesMax) return echouer(new ErreurDocx('docx_trop_entrees', 'Trop d\'entrees dans l\'archive'));
      const nom = entry.fileName;
      if (nomDangereux(nom)) return echouer(new ErreurDocx('docx_chemin', 'Chemin refuse dans l\'archive'));
      if (nom.endsWith('/')) return zip.readEntry();
      if (filtre) {
        if (entry.isEncrypted()) return echouer(invalide('Entree chiffree refusee'));
        if (entrees.has(nom)) return echouer(invalide('Entree dupliquee'));
        if (!filtre.accepte(nom)) return echouer(new ErreurModeleStore(400, 'archive_entree_inconnue', 'Entree inattendue dans l\'archive'));
        entrees.set(nom, entry);
        return zip.readEntry();
      }
      if (RE_INCORPORE.test(nom)) incorpores = true;
      if (entry.isEncrypted()) return echouer(invalide('Entree chiffree refusee'));
      if (/(^|\/)vbaproject\.bin$/i.test(nom) || /\.docm$/i.test(nom)) macros = true;
      if (entrees.has(nom)) return echouer(invalide('Entree dupliquee'));
      if (RE_PARTIE_XML.test(nom) || RE_MEDIA.test(nom)) entrees.set(nom, entry);
      return zip.readEntry();
    });
    if (zip.entryCount > bornes.entreesMax) return echouer(new ErreurDocx('docx_trop_entrees', 'Trop d\'entrees dans l\'archive'));
    zip.readEntry();
  });
}

function lecteurBorne(zip: yauzl.ZipFile, bornes: Bornes): (entry: yauzl.Entry, plafond: number) => Promise<Buffer> {
  let total = 0;
  function flux(entry: yauzl.Entry, plafond: number): Promise<Buffer> {
    return new Promise((resolve, reject) => {
      if (entry.compressionMethod !== 0 && entry.compressionMethod !== 8) return reject(invalide('Compression non prise en charge'));
      zip.openReadStream(entry, (err, lecture) => {
        if (err || !lecture) return reject(invalide());
        const morceaux: Buffer[] = [];
        let taille = 0;
        let fini = false;
        const echouer = (e: Error) => {
          if (fini) return;
          fini = true;
          lecture.destroy();
          reject(e);
        };
        lecture.on('data', (c: Buffer) => {
          if (fini) return;
          taille += c.length;
          total += c.length;
          if (taille > plafond || total > bornes.totalOctetsMax) return echouer(new ErreurDocx('docx_decompression', 'Decompression au-dela des bornes'));
          if (taille > bornes.ratioSeuilOctets && taille / Math.max(1, entry.compressedSize) > bornes.ratioMax) {
            return echouer(new ErreurDocx('docx_decompression', 'Taux de compression excessif'));
          }
          morceaux.push(c);
        });
        lecture.on('error', (e: Error) => echouer(/too many bytes|too few bytes|not enough bytes/i.test(e.message) ? new ErreurDocx('docx_decompression', 'Taille declaree incoherente') : invalide()));
        lecture.on('end', () => {
          if (fini) return;
          fini = true;
          resolve(Buffer.concat(morceaux));
        });
      });
    });
  }
  return flux;
}

export async function ouvrirArchiveDocx(octets: Buffer, bornes: Bornes = BORNES): Promise<ArchiveDocx> {
  if (!Buffer.isBuffer(octets) || octets.length < 22 || octets.readUInt32LE(0) !== 0x04034b50) throw invalide();
  const zip = await ouvrirZip(octets);
  let entrees: Map<string, yauzl.Entry>;
  let objetsIncorpores = false;
  try {
    ({ entrees, objetsIncorpores } = await listerEntrees(zip, bornes));
  } catch (err) {
    zip.close();
    throw err;
  }
  const nombre = zip.entryCount;
  const flux = lecteurBorne(zip, bornes);

  const archive: ArchiveDocx = {
    entrees: nombre,
    noms: new Set(entrees.keys()),
    objetsIncorpores,
    tailleDeclaree: (nom) => entrees.get(nom)?.uncompressedSize ?? null,
    async lire(nom) {
      if (!RE_PARTIE_XML.test(nom)) throw invalide('Partie hors liste blanche');
      const e = entrees.get(nom);
      return e ? flux(e, nom === 'word/document.xml' ? bornes.partieOctetsMax : Math.min(bornes.petitePartieOctetsMax, bornes.partieOctetsMax)) : null;
    },
    async lireMedia(nom) {
      if (!RE_MEDIA.test(nom)) throw invalide('Partie hors liste blanche');
      const e = entrees.get(nom);
      if (!e) return null;
      if (e.uncompressedSize > bornes.imageOctetsMax) return null;
      return flux(e, bornes.imageOctetsMax);
    },
    fermer() {
      zip.close();
    },
  };

  try {
    const types = await archive.lire('[Content_Types].xml');
    if (!types || !entrees.has('word/document.xml')) throw invalide('Ce n\'est pas un document Word');
    if (/macroenabled/i.test(types.toString('latin1').replace(/\u0000/g, ''))) throw new ErreurDocx('docx_macros', 'Document avec macros refuse');
  } catch (err) {
    zip.close();
    throw err;
  }
  return archive;
}

const archiveIllisible = () => new ErreurModeleStore(400, 'archive_invalide', 'Archive illisible');

function enErreurArchive(err: unknown): unknown {
  return err instanceof ErreurDocx && err.code === 'docx_invalide' ? archiveIllisible() : err;
}

export async function ouvrirArchiveListeBlanche(octets: Buffer, filtre: FiltreListeBlanche, bornes: Bornes = BORNES): Promise<ArchiveListeBlanche> {
  if (!Buffer.isBuffer(octets) || octets.length < 22 || octets.readUInt32LE(0) !== 0x04034b50) throw archiveIllisible();
  let zip: yauzl.ZipFile;
  try {
    zip = await ouvrirZip(octets);
  } catch (err) {
    throw enErreurArchive(err);
  }
  let entrees: Map<string, yauzl.Entry>;
  try {
    ({ entrees } = await listerEntrees(zip, bornes, filtre));
  } catch (err) {
    zip.close();
    throw enErreurArchive(err);
  }
  const flux = lecteurBorne(zip, bornes);
  return {
    entrees: zip.entryCount,
    noms: new Set(entrees.keys()),
    async lire(nom) {
      const e = entrees.get(nom);
      if (!e) return null;
      if (e.uncompressedSize > filtre.plafond(nom)) throw new ErreurDocx('docx_decompression', 'Decompression au-dela des bornes');
      try {
        return await flux(e, filtre.plafond(nom));
      } catch (err) {
        throw enErreurArchive(err);
      }
    },
    fermer() {
      zip.close();
    },
  };
}
