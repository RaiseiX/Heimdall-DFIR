import crypto from 'crypto';
import { empreinteContenu, validerContenu } from '../reportTemplates';
import { validerImage } from '../reportIdentite';
import { ErreurModeleStore, LogoImporte, logosCites } from '../reportTemplatesStore';
import { LOGOS_PAR_MODELE_MAX, QUOTA_MODELE, TAILLE_LOGO_MAX } from '../reportTemplateAssets';
import { ouvrirArchiveListeBlanche, FiltreListeBlanche } from '../docxImport/archive';
import { ecrireZip, EntreeZip } from './zip';

export const FORMAT_ARCHIVE = 'heimdall-template';
export const VERSION_ARCHIVE = 1;
export const TAILLE_JSON_MAX = 2 * 1024 * 1024;
export const TAILLE_ARCHIVE_MAX = 50 * 1024 * 1024;
export const EXTENSION_ARCHIVE = '.heimdall-template.zip';

const RE_ASSET = /^assets\/([0-9a-f]{64})\.(png|jpg)$/;
const RE_SHA = /^[0-9a-f]{64}$/;
const CLES_ARCHIVE = ['format', 'version', 'nom', 'description', 'contenu', 'source'];
const MIME_PAR_EXTENSION: Record<string, string> = { png: 'image/png', jpg: 'image/jpeg' };

const FILTRE: FiltreListeBlanche = {
  accepte: (nom) => nom === 'template.json' || RE_ASSET.test(nom),
  plafond: (nom) => (nom === 'template.json' ? TAILLE_JSON_MAX : TAILLE_LOGO_MAX),
};

const format = (message: string) => new ErreurModeleStore(400, 'archive_format', message);

export interface DonneesArchive {
  nom: string;
  description: string;
  contenu: unknown;
  revisionNumero: number;
  empreinte: string;
  logos: Map<string, Buffer>;
}

export function construireArchive(d: DonneesArchive): Buffer {
  const entrees: EntreeZip[] = [];
  const document = {
    format: FORMAT_ARCHIVE,
    version: VERSION_ARCHIVE,
    nom: d.nom,
    description: d.description,
    contenu: d.contenu,
    source: { revision_numero: d.revisionNumero, empreinte: d.empreinte },
  };
  entrees.push({ nom: 'template.json', donnees: Buffer.from(JSON.stringify(document), 'utf8') });
  for (const [sha, octets] of Array.from(d.logos).sort(([a], [b]) => a.localeCompare(b))) {
    const extension = octets[0] === 0x89 ? 'png' : 'jpg';
    entrees.push({ nom: `assets/${sha}.${extension}`, donnees: octets });
  }
  return ecrireZip(entrees);
}

export interface ArchiveAnalysee {
  nom: string;
  description: string;
  contenu: any;
  logos: LogoImporte[];
  empreinteDeclaree: string | null;
  empreinteRecalculee: string;
}

const estObjet = (v: unknown): v is Record<string, any> => typeof v === 'object' && v !== null && !Array.isArray(v);

export async function analyserArchive(octets: Buffer): Promise<ArchiveAnalysee> {
  const archive = await ouvrirArchiveListeBlanche(octets, FILTRE);
  try {
    const brut = await archive.lire('template.json');
    if (!brut) throw format('template.json absent');
    let document: unknown;
    try {
      document = JSON.parse(brut.toString('utf8'));
    } catch {
      throw format('template.json illisible');
    }
    if (!estObjet(document)) throw format('template.json invalide');
    for (const cle of Object.keys(document)) if (!CLES_ARCHIVE.includes(cle)) throw format('Cle inconnue dans template.json');
    if (document.format !== FORMAT_ARCHIVE) throw format('Format d\'archive inconnu');
    if (document.version !== VERSION_ARCHIVE) throw format('Version d\'archive non prise en charge');
    if (typeof document.nom !== 'string' || (document.description !== undefined && typeof document.description !== 'string')) throw format('Nom ou description invalide');
    if (!estObjet(document.contenu)) throw format('Contenu du modele absent');
    let empreinteDeclaree: string | null = null;
    if (document.source !== undefined) {
      if (!estObjet(document.source)) throw format('Source invalide');
      const e = document.source.empreinte;
      if (e !== undefined) {
        if (typeof e !== 'string' || !RE_SHA.test(e)) throw format('Empreinte source invalide');
        empreinteDeclaree = e;
      }
    }

    const fichiers = Array.from(archive.noms).filter((n) => n !== 'template.json').sort();
    if (fichiers.length > LOGOS_PAR_MODELE_MAX) throw new ErreurModeleStore(409, 'logos_quota', 'Quota de logos du modele atteint');
    const cites = new Set(logosCites(document.contenu));
    const logos: LogoImporte[] = [];
    let total = 0;
    for (const nom of fichiers) {
      const [, sha, extension] = RE_ASSET.exec(nom)!;
      if (!cites.has(sha)) throw new ErreurModeleStore(400, 'archive_entree_inconnue', 'Image non citee par le modele');
      const donnees = await archive.lire(nom);
      if (!donnees) throw new ErreurModeleStore(400, 'archive_asset_manquant', 'Image absente');
      if (crypto.createHash('sha256').update(donnees).digest('hex') !== sha) {
        throw new ErreurModeleStore(400, 'archive_asset_altere', 'Image alteree : empreinte differente du nom');
      }
      const image = validerImage(donnees);
      if (!image.ok || image.type !== MIME_PAR_EXTENSION[extension]) {
        throw new ErreurModeleStore(400, 'archive_asset_invalide', 'Image refusee');
      }
      total += donnees.length;
      if (total > QUOTA_MODELE) throw new ErreurModeleStore(409, 'logos_quota', 'Quota de logos du modele atteint');
      logos.push({ sha256: sha, mime: image.type, octets: donnees });
    }
    const presents = new Set(logos.map((l) => l.sha256));
    for (const sha of cites) {
      if (!presents.has(sha)) throw new ErreurModeleStore(400, 'archive_asset_manquant', 'Image citee absente de l\'archive');
    }
    const verdict = validerContenu(document.contenu, { assets: presents });
    if (!verdict.ok) throw new ErreurModeleStore(400, 'modele_invalide', 'Modele importe invalide', verdict.erreurs.slice(0, 10));
    return {
      nom: document.nom,
      description: typeof document.description === 'string' ? document.description : '',
      contenu: document.contenu,
      logos,
      empreinteDeclaree,
      empreinteRecalculee: empreinteContenu(document.contenu),
    };
  } finally {
    archive.fermer();
  }
}

export function nomFichierSur(nom: string): string {
  const base = String(nom ?? '')
    .normalize('NFD')
    .replace(/[̀-ͯ]/g, '')
    .replace(/[^A-Za-z0-9._-]+/g, '_')
    .replace(/\.{2,}/g, '.')
    .replace(/^[._-]+|[._-]+$/g, '')
    .slice(0, 80)
    .replace(/[._-]+$/g, '');
  return /[A-Za-z0-9]/.test(base) ? base : 'modele';
}
