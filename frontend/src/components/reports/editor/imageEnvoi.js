import { reportsAPI } from '../../../utils/api';
import { empreinteValide } from '../collab/imageRapport';

export const SVG_MAX = 1024 * 1024;
export const IMAGE_MAX = 5 * 1024 * 1024;
export const COTE_MAX = 2000;
export const TYPES_IMAGE = ['image/png', 'image/jpeg', 'image/svg+xml'];
export const ACCEPT_IMAGE = TYPES_IMAGE.join(',');

const CODES_STATUT = { 413: 'trop_lourde', 415: 'type_refuse', 422: 'invalide', 429: 'quota' };

export class ErreurImage extends Error {
  constructor(code) {
    super(code);
    this.name = 'ErreurImage';
    this.code = code;
  }
}

function dimensionsBornees(largeur, hauteur) {
  const l = largeur > 0 ? largeur : 800;
  const h = hauteur > 0 ? hauteur : 600;
  const echelle = Math.min(1, COTE_MAX / Math.max(l, h));
  return { largeur: Math.max(1, Math.round(l * echelle)), hauteur: Math.max(1, Math.round(h * echelle)) };
}

async function rasteriserSvg(fichier) {
  const url = URL.createObjectURL(fichier);
  try {
    const image = await new Promise((resolve, reject) => {
      const img = new Image();
      img.onload = () => resolve(img);
      img.onerror = () => reject(new ErreurImage('svg_illisible'));
      img.src = url;
    });
    const { largeur, hauteur } = dimensionsBornees(image.naturalWidth, image.naturalHeight);
    const canvas = document.createElement('canvas');
    canvas.width = largeur;
    canvas.height = hauteur;
    const contexte = canvas.getContext('2d');
    if (!contexte) throw new ErreurImage('svg_illisible');
    contexte.drawImage(image, 0, 0, largeur, hauteur);
    const blob = await new Promise((resolve, reject) => {
      try {
        canvas.toBlob((b) => (b ? resolve(b) : reject(new ErreurImage('svg_illisible'))), 'image/png');
      } catch {
        reject(new ErreurImage('svg_illisible'));
      }
    });
    return blob;
  } catch (e) {
    throw e instanceof ErreurImage ? e : new ErreurImage('svg_illisible');
  } finally {
    URL.revokeObjectURL(url);
  }
}

export async function preparerImage(fichier) {
  const type = fichier && typeof fichier.type === 'string' ? fichier.type.toLowerCase() : '';
  if (!TYPES_IMAGE.includes(type)) throw new ErreurImage('type');
  if (type === 'image/svg+xml') {
    if (fichier.size > SVG_MAX) throw new ErreurImage('svg_trop_lourd');
    return { blob: await rasteriserSvg(fichier), origine: 'svg' };
  }
  if (fichier.size > IMAGE_MAX) throw new ErreurImage('trop_lourde');
  return { blob: fichier, origine: type === 'image/png' ? 'png' : 'jpeg' };
}

export async function televerserImage(caseId, fichier) {
  const { blob, origine } = await preparerImage(fichier);
  let reponse;
  try {
    reponse = await reportsAPI.envoyerImage(caseId, blob, origine);
  } catch (e) {
    const statut = e && e.response && e.response.status;
    throw new ErreurImage(CODES_STATUT[statut] || 'echec');
  }
  const donnees = reponse && reponse.data;
  if (!donnees || !empreinteValide(donnees.sha256)) throw new ErreurImage('echec');
  return donnees;
}
