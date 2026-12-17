import crypto from 'crypto';
import { Pool } from 'pg';
import { ErreurModeleStore, Acteur, creerModeleDepuisContenu, logosCites } from '../reportTemplatesStore';
import { lireLogos } from '../reportTemplateAssets';
import { ErreurDocx } from '../docxImport/erreurs';
import { analyserArchive, construireArchive, nomFichierSur, EXTENSION_ARCHIVE, TAILLE_ARCHIVE_MAX } from './archive';

const { appendAuditRow } = require('../auditChain');

export interface ArchiveExportee { octets: Buffer; nomFichier: string }

export async function exporterModele(pool: Pool, id: number, numero: number | null, acteur: Acteur): Promise<ArchiveExportee> {
  const t = (await pool.query('SELECT name, description FROM report_templates WHERE id = $1', [id])).rows[0];
  if (!t) throw new ErreurModeleStore(404, 'modele_introuvable', 'Template non trouvé');
  const rev = (await pool.query(
    numero === null
      ? 'SELECT id, numero, contenu, empreinte FROM report_template_revisions WHERE template_id = $1 ORDER BY numero DESC LIMIT 1'
      : 'SELECT id, numero, contenu, empreinte FROM report_template_revisions WHERE template_id = $1 AND numero = $2',
    numero === null ? [id] : [id, numero],
  )).rows[0];
  if (!rev) throw new ErreurModeleStore(404, 'revision_introuvable', 'Revision introuvable');
  const cites = logosCites(rev.contenu);
  const logos = await lireLogos(pool, id, cites);
  for (const sha of cites) {
    if (!logos.has(sha)) throw new ErreurModeleStore(409, 'logo_manquant', 'Un logo cite par le modele est indisponible');
  }
  const octets = construireArchive({
    nom: t.name,
    description: t.description ?? '',
    contenu: rev.contenu,
    revisionNumero: rev.numero,
    empreinte: rev.empreinte,
    logos,
  });
  await appendAuditRow(pool, {
    userId: acteur.userId,
    action: 'report_template_exported',
    entityType: 'report_template_rev',
    entityId: rev.id,
    details: {
      template_id: id,
      numero: rev.numero,
      empreinte: rev.empreinte,
      sha256_archive: crypto.createHash('sha256').update(octets).digest('hex'),
      taille: octets.length,
      logos: cites.length,
    },
    ipAddress: acteur.ip ?? null,
  });
  return { octets, nomFichier: `${nomFichierSur(t.name)}${EXTENSION_ARCHIVE}` };
}

export interface ResultatImportArchive {
  template: { id: number; nom: string };
  logos: number;
  brouillon: false;
}

export async function importerArchive(pool: Pool, octets: Buffer, options: Acteur & { nom: unknown }): Promise<ResultatImportArchive> {
  if (octets.length > TAILLE_ARCHIVE_MAX) throw new ErreurDocx('docx_trop_gros', 'Fichier de 50 Mo au plus');
  const analyse = await analyserArchive(octets);
  const cree = await creerModeleDepuisContenu(pool, {
    nom: options.nom,
    description: analyse.description,
    contenu: analyse.contenu,
    logos: analyse.logos,
    origine: 'importe',
    action: 'report_template_imported',
    userId: options.userId,
    ip: options.ip,
    details: {
      source: 'archive',
      sha256_archive: crypto.createHash('sha256').update(octets).digest('hex'),
      taille: octets.length,
      images: analyse.logos.map((l) => l.sha256).sort(),
      empreinte_declaree: analyse.empreinteDeclaree,
      empreinte_recalculee: analyse.empreinteRecalculee,
    },
  });
  return { template: { id: cree.id, nom: cree.nom }, logos: analyse.logos.length, brouillon: false };
}
