import crypto from 'crypto';
import zlib from 'zlib';
import { Pool } from 'pg';
import { validerImage, typeImage, LIMITES_CAPTURE } from './reportIdentite';

const { appendAuditRow } = require('./auditChain');

export const LIMITES_IMAGE = Object.freeze({
  tailleMax: 5 * 1024 * 1024,
  imagesMax: 500,
  octetsMax: 200 * 1024 * 1024,
  empreintesMax: 500,
});

const CONTRAINTE_DOSSIER = 'report_images_case_id_fkey';
const ATTENTE_VERROU = '3s';
const RE_SHA = /^[0-9a-f]{64}$/;
const RE_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ORIGINES = ['png', 'jpeg', 'svg'];
const STATUT_REFUS: Record<string, number> = { type_refuse: 415, illisible: 422, trop_grande: 422 };

export class ErreurImage extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export interface ImageDeposee { sha256: string; mime: string; largeur: number; hauteur: number; taille: number; existait: boolean }
export interface ImageLue { sha256: string; mime: string; origine: string; largeur: number; hauteur: number; taille: number; octets: Buffer }
export interface QuotaImages { images: number; octets: number }

const T_IHDR = 0x49484452;
const T_PLTE = 0x504c5445;
const T_TRNS = 0x74524e53;
const T_IDAT = 0x49444154;
const T_IEND = 0x49454e44;
const PNG_NUMERIQUES = new Map<number, number>([
  [0x67414d41, 4],
  [0x6348524d, 32],
  [0x73524742, 1],
  [0x70485973, 9],
]);

class Sortie {
  private tampon: Buffer;
  private n = 0;
  private debut = 0;
  private fin = 0;
  constructor(private source: Buffer, marge: number) {
    this.tampon = Buffer.allocUnsafe(source.length + marge);
  }
  private vider(): void {
    if (this.fin > this.debut) this.n += this.source.copy(this.tampon, this.n, this.debut, this.fin);
    this.debut = 0;
    this.fin = 0;
  }
  copier(debut: number, fin: number): void {
    if (fin <= debut) return;
    if (this.fin > this.debut && debut === this.fin) {
      this.fin = fin;
      return;
    }
    this.vider();
    this.debut = debut;
    this.fin = fin;
  }
  ecrire(octets: ArrayLike<number>): void {
    this.vider();
    for (let i = 0; i < octets.length; i += 1) this.tampon[this.n++] = octets[i];
  }
  resultat(): Buffer {
    this.vider();
    return Buffer.from(this.tampon.subarray(0, this.n));
  }
}

function nettoyerPng(o: Buffer): Buffer | null {
  if (o.length < 33) return null;
  const sortie = new Sortie(o, 0);
  sortie.copier(0, 8);
  let pos = 8;
  let premier = true;
  let idatVu = false;
  let idatFini = false;
  const vus = new Set<number>();
  while (pos + 12 <= o.length) {
    const longueur = o.readUInt32BE(pos);
    if (longueur > o.length - pos - 12) return null;
    const fin = pos + 12 + longueur;
    const type = o.readUInt32BE(pos + 4);
    if (premier && (type !== T_IHDR || longueur !== 13)) return null;
    premier = false;
    if (type === T_IDAT) {
      if (idatFini) return null;
      idatVu = true;
      sortie.copier(pos, fin);
    } else {
      if (idatVu) idatFini = true;
      if (type === T_IEND) {
        if (fin !== o.length || !idatVu) return null;
        sortie.copier(pos, fin);
        return sortie.resultat();
      }
      if (type === T_IHDR || type === T_PLTE || type === T_TRNS) {
        if (type === T_IHDR && vus.has(type)) return null;
        vus.add(type);
        sortie.copier(pos, fin);
      } else {
        const attendu = PNG_NUMERIQUES.get(type);
        if (attendu !== undefined) {
          if (longueur === attendu && !idatVu && !vus.has(type)) {
            vus.add(type);
            sortie.copier(pos, fin);
          }
        } else if ((o[pos + 4] & 0x20) === 0) {
          return null;
        }
      }
    }
    pos = fin;
  }
  return null;
}

function flotZlibExact(png: Buffer, largeur: number, hauteur: number): boolean {
  const idat: Buffer[] = [];
  let pos = 8;
  while (pos + 12 <= png.length) {
    const longueur = png.readUInt32BE(pos);
    const type = png.readUInt32BE(pos + 4);
    if (type === T_IDAT) idat.push(png.subarray(pos + 8, pos + 8 + longueur));
    pos += 12 + longueur;
  }
  const flux = Buffer.concat(idat);
  try {
    const r = zlib.inflateSync(flux, { info: true, maxOutputLength: largeur * hauteur * 4 + hauteur + 1 }) as unknown as { engine: { bytesWritten: number } };
    return r.engine.bytesWritten === flux.length;
  } catch {
    return false;
  }
}

const SOF_STANDARD = new Set([0xc0, 0xc1, 0xc2]);
const GARDES_VERBATIM = new Set([0xc4, 0xdb, 0xdd]);
const SOF_AUTRES = new Set([0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf]);
const ADOBE = [0x41, 0x64, 0x6f, 0x62, 0x65];

function nettoyerJpeg(o: Buffer): Buffer | null {
  if (o.length < 4 || o[0] !== 0xff || o[1] !== 0xd8) return null;
  const sortie = new Sortie(o, 32);
  sortie.ecrire([0xff, 0xd8]);
  let pos = 2;
  let sof = false;
  let balayage = false;
  let jfif = false;
  let adobe = false;
  while (true) {
    if (pos >= o.length || o[pos] !== 0xff) return null;
    while (pos + 1 < o.length && o[pos + 1] === 0xff) pos += 1;
    if (pos + 2 > o.length) return null;
    const m = o[pos + 1];
    if (m === 0xd9) {
      if (!sof || !balayage || pos + 2 !== o.length) return null;
      sortie.ecrire([0xff, 0xd9]);
      return sortie.resultat();
    }
    if (m < 0xc0 || m === 0xd8 || (m >= 0xd0 && m <= 0xd7)) return null;
    if (pos + 4 > o.length) return null;
    const longueur = o.readUInt16BE(pos + 2);
    if (longueur < 2 || pos + 2 + longueur > o.length) return null;
    const fin = pos + 2 + longueur;
    if (SOF_STANDARD.has(m) || SOF_AUTRES.has(m)) {
      if (sof || balayage) return null;
      sof = true;
      sortie.copier(pos, fin);
    } else if (GARDES_VERBATIM.has(m)) {
      sortie.copier(pos, fin);
    } else if (m === 0xe0) {
      if (!jfif && !sof && longueur >= 16 && o.toString('latin1', pos + 4, pos + 9) === 'JFIF\0' && o[pos + 11] <= 2) {
        jfif = true;
        sortie.ecrire([0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00]);
        sortie.ecrire(o.subarray(pos + 9, pos + 16));
        sortie.ecrire([0, 0]);
      }
    } else if (m === 0xee) {
      if (!adobe && !sof && longueur === 14 && ADOBE.every((b, i) => o[pos + 4 + i] === b) && o[pos + 15] <= 2) {
        adobe = true;
        sortie.copier(pos, fin);
      }
    } else if (m === 0xda) {
      if (!sof) return null;
      sortie.copier(pos, fin);
      balayage = true;
      let p = fin;
      const debut = p;
      while (true) {
        p = o.indexOf(0xff, p);
        if (p === -1 || p + 1 >= o.length) return null;
        const suivant = o[p + 1];
        if (suivant === 0x00 || (suivant >= 0xd0 && suivant <= 0xd7)) { p += 2; continue; }
        if (suivant === 0xff) { p += 1; continue; }
        break;
      }
      sortie.copier(debut, p);
      pos = p;
      continue;
    }
    pos = fin;
  }
}

function nettoyer(octets: Buffer, mime: string): Buffer | null {
  if (mime === 'image/png') return nettoyerPng(octets);
  if (mime === 'image/jpeg') return nettoyerJpeg(octets);
  return octets;
}

export function retirerMetadonnees(octets: Buffer, mime: string): Buffer {
  if (!Buffer.isBuffer(octets)) return octets;
  return nettoyer(octets, mime) ?? octets;
}

function verifierDossier(caseId: unknown): string {
  if (typeof caseId !== 'string' || !RE_UUID.test(caseId)) throw new ErreurImage(400, 'dossier_invalide', 'Dossier invalide');
  return caseId.toLowerCase();
}

export interface ParametresDepot {
  caseId: string;
  octets: Buffer;
  origine: string | null | undefined;
  userId: string | number | null;
  ip?: string | null;
  quota?: Partial<QuotaImages>;
}

export function preparerImage(octets: Buffer, origine: string | null | undefined) {
  if (!Buffer.isBuffer(octets) || octets.length === 0) throw new ErreurImage(400, 'image_vide', 'Fichier vide');
  if (octets.length > LIMITES_IMAGE.tailleMax) throw new ErreurImage(413, 'image_trop_lourde', 'Image de 5 Mio au plus');
  const mime = typeImage(octets);
  if (!mime) throw new ErreurImage(415, 'image_type_refuse', 'PNG ou JPEG attendu');
  const declaree = origine === undefined || origine === null || origine === '' ? (mime === 'image/png' ? 'png' : 'jpeg') : origine;
  const attendue = mime === 'image/png' ? 'png' : 'jpeg';
  if (typeof declaree !== 'string' || !ORIGINES.includes(declaree) || (declaree !== 'svg' && declaree !== attendue)) {
    throw new ErreurImage(400, 'image_origine_invalide', 'Origine invalide');
  }
  const net = nettoyer(octets, mime);
  if (!net) throw new ErreurImage(422, 'image_illisible', 'Image refusee');
  const validation = validerImage(net, LIMITES_CAPTURE);
  if (!validation.ok) throw new ErreurImage(STATUT_REFUS[validation.raison], `image_${validation.raison}`, 'Image refusee');
  if (mime === 'image/png' && !flotZlibExact(net, validation.largeur, validation.hauteur)) throw new ErreurImage(422, 'image_illisible', 'Image refusee');
  const sha256 = crypto.createHash('sha256').update(net).digest('hex');
  return { octets: net, mime: validation.type, origine: declaree, largeur: validation.largeur, hauteur: validation.hauteur, sha256 };
}

export async function deposerImage(pool: Pool, p: ParametresDepot): Promise<ImageDeposee> {
  const caseId = verifierDossier(p.caseId);
  const image = preparerImage(p.octets, p.origine);
  const quota = { images: p.quota?.images ?? LIMITES_IMAGE.imagesMax, octets: p.quota?.octets ?? LIMITES_IMAGE.octetsMax };
  const retour = (existait: boolean): ImageDeposee => ({
    sha256: image.sha256, mime: image.mime, largeur: image.largeur, hauteur: image.hauteur, taille: image.octets.length, existait,
  });

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query(`SET LOCAL lock_timeout = '${ATTENTE_VERROU}'`);
    try {
      await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 7))', [`report_images:${caseId}`]);
    } catch (err: any) {
      if (err && err.code === '55P03') throw new ErreurImage(503, 'image_occupe', 'Depot en cours, reessayer');
      throw err;
    }
    const existant = (await client.query('SELECT 1 FROM report_images WHERE case_id = $1 AND sha256 = $2', [caseId, image.sha256])).rows[0];
    if (existant) {
      await client.query('COMMIT');
      return retour(true);
    }
    const usage = (await client.query(
      'SELECT count(*)::int AS n, COALESCE(sum(taille), 0)::bigint AS octets FROM report_images WHERE case_id = $1', [caseId])).rows[0];
    if (usage.n >= quota.images || Number(usage.octets) + image.octets.length > quota.octets) {
      throw new ErreurImage(429, 'images_quota', 'Quota d\'images du dossier atteint');
    }
    const insere = await client.query(
      `INSERT INTO report_images (case_id, sha256, mime, origine, taille, largeur, hauteur, octets, cree_par)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
       ON CONFLICT (case_id, sha256) DO NOTHING`,
      [caseId, image.sha256, image.mime, image.origine, image.octets.length, image.largeur, image.hauteur, image.octets, p.userId ?? null]);
    if (!insere.rowCount) {
      await client.query('COMMIT');
      return retour(true);
    }
    await appendAuditRow(client, {
      userId: p.userId ?? null,
      action: 'report_image_added',
      entityType: 'case',
      entityId: caseId,
      details: { case_id: caseId, sha256: image.sha256, taille: image.octets.length, origine: image.origine },
      ipAddress: p.ip ?? null,
    });
    await client.query('COMMIT');
    return retour(false);
  } catch (err: any) {
    await client.query('ROLLBACK').catch(() => {});
    if (err && err.code === '23503') {
      if (err.constraint === CONTRAINTE_DOSSIER) throw new ErreurImage(404, 'dossier_introuvable', 'Dossier introuvable');
      throw new ErreurImage(500, 'image_erreur_interne', 'Erreur serveur');
    }
    throw err;
  } finally {
    client.release();
  }
}

export async function lireImage(pool: Pick<Pool, 'query'>, caseId: string, sha256: string): Promise<ImageLue | null> {
  if (typeof caseId !== 'string' || !RE_UUID.test(caseId) || typeof sha256 !== 'string' || !RE_SHA.test(sha256)) return null;
  const ligne = (await pool.query(
    'SELECT sha256, mime, origine, taille, largeur, hauteur, octets FROM report_images WHERE case_id = $1 AND sha256 = $2',
    [caseId.toLowerCase(), sha256])).rows[0];
  if (!ligne) return null;
  const octets: Buffer = ligne.octets;
  const calcule = crypto.createHash('sha256').update(octets).digest('hex');
  if (calcule !== sha256 || octets.length !== Number(ligne.taille)) {
    throw new ErreurImage(500, 'image_integrite', 'Integrite de l\'image compromise');
  }
  return { sha256, mime: String(ligne.mime), origine: String(ligne.origine), taille: octets.length, largeur: Number(ligne.largeur), hauteur: Number(ligne.hauteur), octets };
}

export async function imagesDuDossier(pool: Pick<Pool, 'query'>, caseId: string, sha256s: unknown[]): Promise<Set<string>> {
  if (!Array.isArray(sha256s)) return new Set();
  if (sha256s.length > LIMITES_IMAGE.empreintesMax) throw new ErreurImage(400, 'trop_d_empreintes', 'Trop d\'empreintes demandees');
  const valides = Array.from(new Set(sha256s.filter((s): s is string => typeof s === 'string' && RE_SHA.test(s))));
  if (!valides.length || typeof caseId !== 'string' || !RE_UUID.test(caseId)) return new Set();
  const r = await pool.query('SELECT sha256 FROM report_images WHERE case_id = $1 AND sha256 = ANY($2::text[])', [caseId.toLowerCase(), valides]);
  return new Set(r.rows.map((x: any) => String(x.sha256)));
}

export const IMAGES_PDF_MAX = 100;
export const IMAGES_PDF_PIXELS_MAX = 60_000_000;
const LIMITE = Buffer.alloc(0);

const SIGNATURE_PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

function pixelsDe(octets: Buffer): number | null {
  if (!Buffer.isBuffer(octets)) return null;
  if (octets.length >= 24 && octets.subarray(0, 8).equals(SIGNATURE_PNG)) {
    const l = octets.readUInt32BE(16);
    const h = octets.readUInt32BE(20);
    return l > 0 && h > 0 ? l * h : null;
  }
  const v = validerImage(octets, LIMITES_CAPTURE);
  return v.ok ? v.largeur * v.hauteur : null;
}

export function contientImages(blocs: Record<string, any[]> | null | undefined): boolean {
  if (!blocs || typeof blocs !== 'object') return false;
  return Object.values(blocs).some((liste) => Array.isArray(liste) && allBlocks(liste).some((b) => !!b && typeof b === 'object' && b.type === 'image'));
}

// Images are only allowed at the root or directly inside a callout.
const allBlocks = (liste: any[]): any[] => liste.flatMap((b) => (b?.type === 'callout' && Array.isArray(b.blocs) ? [b, ...b.blocs] : [b]));

export const imageHashes = (blocs: Record<string, any[]>): string[] =>
  Object.values(blocs).flatMap((liste) => (Array.isArray(liste) ? allBlocks(liste) : [])).filter((b) => b?.type === 'image').map((b) => String(b.sha256));

export interface OptionsImagesPdf {
  auditer?: (action: string, details: Record<string, unknown>) => Promise<unknown> | unknown;
}

export async function resoudreImagesPourPdf<T extends Record<string, any[]>>(
  pool: Pick<Pool, 'query'>, caseId: string, blocs: T, options: OptionsImagesPdf = {},
): Promise<T> {
  const entrees = Object.entries(blocs);
  const estImage = (b: any): boolean => !!b && typeof b === 'object' && b.type === 'image';
  if (!contientImages(blocs)) return blocs;

  const lues = new Map<string, Buffer | null>();
  const audites = new Set<string>();
  let vues = 0;
  let pixels = 0;
  const sortie: Record<string, any[]> = {};
  const resolve = async (liste: any[]): Promise<any[]> => {
    const resultat: any[] = [];
    for (const bloc of liste) {
      if (bloc?.type === 'callout' && Array.isArray(bloc.blocs)) {
        resultat.push({ ...bloc, blocs: await resolve(bloc.blocs) });
        continue;
      }
      if (!estImage(bloc)) {
        resultat.push(bloc);
        continue;
      }
      const { octets: _octets, etat: _etat, usages: _usages, ...propre } = bloc;
      vues += 1;
      if (vues > IMAGES_PDF_MAX) {
        resultat.push({ ...propre, etat: 'limite' });
        continue;
      }
      const sha = propre.sha256;
      if (!lues.has(sha)) {
        let octets: Buffer | null = null;
        let hors = false;
        try {
          const image = await lireImage(pool, caseId, sha);
          if (image) {
            const px = pixelsDe(image.octets);
            if (px === null) octets = null;
            else if (pixels + px > IMAGES_PDF_PIXELS_MAX) hors = true;
            else {
              pixels += px;
              octets = image.octets;
            }
          }
        } catch (err: any) {
          octets = null;
          if (err instanceof ErreurImage && err.code === 'image_integrite' && typeof sha === 'string' && RE_SHA.test(sha) && !audites.has(sha) && options.auditer) {
            audites.add(sha);
            try {
              await options.auditer('report_image_integrite', { case_id: caseId, sha256: sha.slice(0, 16) });
            } catch {
              audites.add(sha);
            }
          }
        }
        lues.set(sha, hors ? LIMITE : octets);
      }
      const lue = lues.get(sha) ?? null;
      if (lue === LIMITE) resultat.push({ ...propre, etat: 'limite' });
      else resultat.push(lue ? { ...propre, octets: lue } : { ...propre, etat: 'indisponible' });
    }
    return resultat;
  };
  for (const [nom, liste] of entrees) sortie[nom] = Array.isArray(liste) ? await resolve(liste) : liste;
  const compte = new Map<string, number>();
  for (const liste of Object.values(sortie)) {
    if (!Array.isArray(liste)) continue;
    for (const b of allBlocks(liste)) if (estImage(b) && Buffer.isBuffer(b.octets)) compte.set(b.sha256, (compte.get(b.sha256) ?? 0) + 1);
  }
  for (const liste of Object.values(sortie)) {
    if (!Array.isArray(liste)) continue;
    for (const b of allBlocks(liste)) if (estImage(b) && Buffer.isBuffer(b.octets)) b.usages = compte.get(b.sha256);
  }
  return sortie as T;
}
