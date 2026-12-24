import * as Y from 'yjs';
import crypto from 'crypto';
import { Pool } from 'pg';
import logger from '../config/logger';
import { createDocRegistry } from './yDocRegistry';
import { aplatir, cleAutorisee, fusion3, Carte } from './modeleCarte';

export const RACINE = 'modele';
export const CONTRIBUTEURS_MAX = 50;
export const CLES_PAR_CONTRIBUTEUR_MAX = 100;
export const JOURNAL_MAX = 200;
export const FENETRE_JOURNAL_MS = 5000;
const REGISTRE_OCTETS_MAX = 200000;
const ETATS_MAX = 200;

export interface EntreeJournalModele { u: string; c: string; t: number }

export interface MetaModele { format: unknown; version: unknown; rendu?: unknown }

export interface EtatModele {
  baseNumero: number;
  contenuBase: any;
  meta: MetaModele;
  generation: string;
  contributeurs: Map<string, Set<string>>;
  journal: EntreeJournalModele[];
  tronque: boolean;
  assets: Set<string> | null;
  taille: { instant: number; octets: number } | null;
  sequences: Map<string, number>;
  compteur: number;
  derniereCompaction: number;
}

export const etats = new Map<string, EtatModele>();

const RE_SECTION_FEUILLE = /^structure\.section\.([a-z0-9_]{1,40})\.(?:titre|texte_fixe|obligatoire|editable|starter_text)$/;

export function purgerCarte(carte: Carte): Carte {
  const ordre = Array.isArray(carte['structure.sections']) ? new Set<string>(carte['structure.sections']) : new Set<string>();
  const sortie: Carte = {};
  for (const [k, v] of Object.entries(carte)) {
    if (!cleAutorisee(k) || v === undefined) continue;
    const m = RE_SECTION_FEUILLE.exec(k);
    if (m && !ordre.has(m[1])) continue;
    sortie[k] = v;
  }
  return sortie;
}

function nettoyerEtats(): void {
  if (etats.size <= ETATS_MAX) return;
  for (const id of Array.from(etats.keys())) {
    if (!registre.isLive(id)) etats.delete(id);
  }
}

function registreDepuis(brut: any): { contributeurs: Map<string, Set<string>>; journal: EntreeJournalModele[] } {
  const contributeurs = new Map<string, Set<string>>();
  const journal: EntreeJournalModele[] = [];
  if (brut && typeof brut === 'object') {
    const c = brut.contributeurs;
    if (c && typeof c === 'object' && !Array.isArray(c)) {
      for (const [u, v] of Object.entries<any>(c).slice(0, CONTRIBUTEURS_MAX)) {
        const cles = Array.isArray(v?.cles) ? v.cles.filter((x: unknown) => typeof x === 'string' && cleAutorisee(x)) : [];
        contributeurs.set(u, new Set<string>(cles.slice(0, CLES_PAR_CONTRIBUTEUR_MAX)));
      }
    }
    if (Array.isArray(brut.journal)) {
      for (const e of brut.journal.slice(-JOURNAL_MAX)) {
        if (e && typeof e.u === 'string' && typeof e.c === 'string' && Number.isFinite(e.t) && cleAutorisee(e.c)) journal.push({ u: e.u, c: e.c, t: e.t });
      }
    }
  }
  return { contributeurs, journal };
}

export function registreSerialisable(etat: EtatModele): { contributeurs: Record<string, { cles: string[] }>; journal: EntreeJournalModele[] } {
  const contributeurs: Record<string, { cles: string[] }> = {};
  for (const [u, cles] of etat.contributeurs) contributeurs[u] = { cles: Array.from(cles) };
  let journal = etat.journal.slice(-JOURNAL_MAX);
  let sortie = { contributeurs, journal };
  while (journal.length > 0 && Buffer.byteLength(JSON.stringify(sortie)) > REGISTRE_OCTETS_MAX) {
    journal = journal.slice(Math.ceil(journal.length / 2));
    sortie = { contributeurs, journal };
  }
  if (Buffer.byteLength(JSON.stringify(sortie)) > REGISTRE_OCTETS_MAX) {
    for (const u of Object.keys(contributeurs)) contributeurs[u] = { cles: contributeurs[u].cles.slice(0, 20) };
  }
  return sortie;
}

async function charger(pool: Pool, id: string): Promise<Y.Doc> {
  const templateId = Number(id);
  const derniere = (await pool.query(
    'SELECT numero, contenu FROM report_template_revisions WHERE template_id = $1 ORDER BY numero DESC LIMIT 1',
    [templateId],
  )).rows[0];
  if (!derniere) throw Object.assign(new Error('modele introuvable'), { code: 'modele_introuvable' });
  const brouillon = (await pool.query(
    'SELECT base_numero, ydoc, registre FROM report_template_drafts WHERE template_id = $1',
    [templateId],
  )).rows[0];
  const carteDerniere = aplatir(derniere.contenu);
  let carte: Carte = carteDerniere;
  let registreBrut: any = null;
  if (brouillon) {
    let carteBrouillon: Carte | null = null;
    const temporaire = new Y.Doc();
    try {
      Y.applyUpdate(temporaire, new Uint8Array(brouillon.ydoc), 'db');
      carteBrouillon = temporaire.getMap(RACINE).toJSON() as Carte;
    } catch (err: any) {
      logger.warn('[modeleDraft] draft unreadable, ignored', { id, err: err?.message });
    } finally {
      temporaire.destroy();
    }
    if (carteBrouillon) {
      registreBrut = brouillon.registre;
      if (brouillon.base_numero === derniere.numero) {
        carte = carteBrouillon;
      } else {
        const base = (await pool.query(
          'SELECT contenu FROM report_template_revisions WHERE template_id = $1 AND numero = $2',
          [templateId, brouillon.base_numero],
        )).rows[0];
        carte = fusion3(base ? aplatir(base.contenu) : carteDerniere, carteBrouillon, carteDerniere);
      }
    }
  }
  carte = purgerCarte(carte);
  const doc = new Y.Doc();
  const map = doc.getMap(RACINE);
  doc.transact(() => { for (const [k, v] of Object.entries(carte)) map.set(k, v); }, 'db');
  const { contributeurs, journal } = registreDepuis(registreBrut);
  nettoyerEtats();
  etats.set(id, {
    baseNumero: derniere.numero,
    contenuBase: derniere.contenu,
    meta: { format: derniere.contenu?.format, version: derniere.contenu?.version, rendu: derniere.contenu?.rendu },
    generation: crypto.randomUUID(),
    contributeurs,
    journal,
    tronque: false,
    assets: null,
    taille: null,
    sequences: new Map<string, number>(),
    compteur: 0,
    derniereCompaction: 0,
  });
  return doc;
}

async function sauver(pool: Pool, id: string, doc: Y.Doc, meta: { auteur: string | null }): Promise<void> {
  const etat = etats.get(id);
  if (!etat) return;
  const ydoc = Buffer.from(Y.encodeStateAsUpdate(doc));
  await pool.query(
    `INSERT INTO report_template_drafts (template_id, base_numero, ydoc, registre, updated_by, updated_at)
     VALUES ($1, $2, $3, $4::jsonb, $5, NOW())
     ON CONFLICT (template_id) DO UPDATE
       SET base_numero = EXCLUDED.base_numero, ydoc = EXCLUDED.ydoc, registre = EXCLUDED.registre,
           updated_by = COALESCE(EXCLUDED.updated_by, report_template_drafts.updated_by), updated_at = NOW()`,
    [Number(id), etat.baseNumero, ydoc, JSON.stringify(registreSerialisable(etat)), meta.auteur],
  );
}

export const registre = createDocRegistry({ load: charger, save: sauver }, { label: 'modeleDraft' });

export function noterEdition(id: string, userId: string, cles: string[], maintenant: number = Date.now()): EntreeJournalModele[] {
  const etat = etats.get(id);
  if (!etat) return [];
  const ajoutees: EntreeJournalModele[] = [];
  let ensemble = etat.contributeurs.get(userId);
  if (!ensemble && etat.contributeurs.size < CONTRIBUTEURS_MAX) {
    ensemble = new Set<string>();
    etat.contributeurs.set(userId, ensemble);
  }
  for (const cle of cles) {
    etat.compteur += 1;
    etat.sequences.set(cle, etat.compteur);
    if (ensemble) {
      if (ensemble.has(cle) || ensemble.size < CLES_PAR_CONTRIBUTEUR_MAX) ensemble.add(cle);
      else etat.tronque = true;
    } else {
      etat.tronque = true;
    }
    const recent = etat.journal.slice(-20).reverse().find((e) => e.u === userId && e.c === cle);
    if (recent && maintenant - recent.t < FENETRE_JOURNAL_MS) continue;
    const entree = { u: userId, c: cle, t: maintenant };
    etat.journal.push(entree);
    ajoutees.push(entree);
  }
  if (etat.journal.length > JOURNAL_MAX) etat.journal.splice(0, etat.journal.length - JOURNAL_MAX);
  return ajoutees;
}

export async function semerBrouillonModele(
  db: Pick<Pool, 'query'>,
  templateId: number,
  baseNumero: number,
  contenu: any,
  userId: string | null,
): Promise<void> {
  const doc = new Y.Doc();
  const carte = purgerCarte(aplatir(contenu));
  doc.transact(() => {
    const m = doc.getMap(RACINE);
    for (const [k, v] of Object.entries(carte)) m.set(k, v);
  }, 'db');
  const ydoc = Buffer.from(Y.encodeStateAsUpdate(doc));
  doc.destroy();
  await db.query(
    `INSERT INTO report_template_drafts (template_id, base_numero, ydoc, registre, updated_by, updated_at)
     VALUES ($1, $2, $3, $4::jsonb, $5, NOW())
     ON CONFLICT (template_id) DO UPDATE
       SET base_numero = EXCLUDED.base_numero, ydoc = EXCLUDED.ydoc, registre = EXCLUDED.registre,
           updated_by = EXCLUDED.updated_by, updated_at = NOW()`,
    [templateId, baseNumero, ydoc, JSON.stringify({ contributeurs: {}, journal: [] }), userId],
  );
}
