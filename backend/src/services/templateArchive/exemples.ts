import fs from 'fs';
import path from 'path';
import { Pool } from 'pg';
import logger from '../../config/logger';
import { validerContenu } from '../reportTemplates';
import { Acteur, creerModeleDepuisContenu, ErreurModeleStore } from '../reportTemplatesStore';

const DOSSIER_EXEMPLES = path.resolve(__dirname, '..', '..', '..', 'assets', 'modeles-exemples');
const RE_ID = /^[a-z0-9][a-z0-9-]{0,63}$/;

export interface Exemple { id: string; nom: string; description: string; contenu: any }
export interface ExempleResume { id: string; nom: string; description: string }

let cache: Map<string, Exemple> | null = null;

function charger(): Map<string, Exemple> {
  if (cache) return cache;
  const exemples = new Map<string, Exemple>();
  for (const fichier of fs.readdirSync(DOSSIER_EXEMPLES).filter((f) => f.endsWith('.json')).sort()) {
    const id = fichier.slice(0, -5);
    if (!RE_ID.test(id)) continue;
    try {
      const brut = JSON.parse(fs.readFileSync(path.join(DOSSIER_EXEMPLES, fichier), 'utf8'));
      const verdict = validerContenu(brut?.contenu, { assets: new Set() });
      if (!verdict.ok || typeof brut.nom !== 'string' || typeof brut.description !== 'string') {
        logger.warn('[modeles-exemples] exemple invalide ignore', { id });
        continue;
      }
      exemples.set(id, { id, nom: brut.nom, description: brut.description, contenu: brut.contenu });
    } catch (err) {
      logger.warn('[modeles-exemples] exemple illisible ignore', { id, err: err instanceof Error ? err.message : String(err) });
    }
  }
  cache = exemples;
  return exemples;
}

export function listerExemples(): ExempleResume[] {
  return Array.from(charger().values(), (e) => ({ id: e.id, nom: e.nom, description: e.description }));
}

export function lireExemple(id: unknown): Exemple | null {
  if (typeof id !== 'string' || !RE_ID.test(id)) return null;
  return charger().get(id) ?? null;
}

export async function copierExemple(pool: Pool, id: unknown, options: Acteur & { nom: unknown }): Promise<{ id: number; nom: string }> {
  const exemple = lireExemple(id);
  if (!exemple) throw new ErreurModeleStore(404, 'exemple_introuvable', 'Exemple introuvable');
  const contenu = JSON.parse(JSON.stringify(exemple.contenu));
  const cree = await creerModeleDepuisContenu(pool, {
    nom: options.nom,
    description: exemple.description,
    contenu,
    origine: 'cree',
    action: 'report_template_created_from_example',
    userId: options.userId,
    ip: options.ip,
    details: { exemple_id: exemple.id },
  });
  return { id: cree.id, nom: cree.nom };
}
