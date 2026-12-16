import crypto from 'crypto';
import { Pool } from 'pg';
import { ArchiveDocx, Bornes, BORNES, ouvrirArchiveDocx } from './archive';
import { ErreurDocx } from './erreurs';
import { construireModele, ResultatAnalyse } from './mapping';
import { validerContenu } from '../reportTemplates';
import { Acteur, creerModeleImporte, nomValide } from '../reportTemplatesStore';

export { ErreurDocx } from './erreurs';
export { BORNES } from './archive';
export type { ResultatAnalyse } from './mapping';

export const TAILLE_DOCX_MAX = 50 * 1024 * 1024;

export async function analyserDocx(octets: Buffer, bornes: Bornes = BORNES): Promise<ResultatAnalyse> {
  const archive: ArchiveDocx = await ouvrirArchiveDocx(octets, bornes);
  try {
    const resultat = await construireModele(archive);
    const verdict = validerContenu(resultat.contenu, { assets: new Set(resultat.logos.keys()) });
    if (!verdict.ok) throw new ErreurDocx('docx_invalide', 'Modele importe invalide', 400, verdict.erreurs.slice(0, 10));
    return resultat;
  } finally {
    archive.fermer();
  }
}

export interface ResultatImport {
  template: { id: number; nom: string };
  rapport: ResultatAnalyse['rapport'];
  brouillon: true;
}

export async function importerDocx(pool: Pool, octets: Buffer, options: Acteur & { nom: unknown }): Promise<ResultatImport> {
  const nom = nomValide(options.nom);
  if (octets.length > TAILLE_DOCX_MAX) throw new ErreurDocx('docx_trop_gros', 'Fichier de 50 Mo au plus');
  const analyse = await analyserDocx(octets);
  const modele = await creerModeleImporte(pool, {
    nom,
    userId: options.userId,
    ip: options.ip,
    contenuBrouillon: analyse.contenu,
    logos: Array.from(analyse.logos, ([sha256, image]) => ({ sha256, mime: image.mime, octets: image.octets })),
    sha256Docx: crypto.createHash('sha256').update(octets).digest('hex'),
    tailleDocx: octets.length,
    entreesLues: analyse.entrees,
    lignesRapport: analyse.rapport.length,
    categories: analyse.categories,
  });
  return { template: modele, rapport: analyse.rapport, brouillon: true };
}
