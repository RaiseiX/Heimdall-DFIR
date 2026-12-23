import * as Y from 'yjs';
import crypto from 'crypto';
import { Pool } from 'pg';
import logger from '../config/logger';
import { ErreurModeleStore, assetsDuModele, reviserModele } from './reportTemplatesStore';
import { aplatir, champsModifies, fusion3, normaliserHauteurs, reconstituer, Carte } from './modeleCarte';
import { validerUpdateModele } from './modeleUpdateValidator';
import {
  RACINE, etats, noterEdition, purgerCarte, registre, registreSerialisable, FENETRE_JOURNAL_MS,
} from './modeleDocRegistry';

export const ABONNES_MAX = 20;
export const DOCS_LIVE_MAX = 50;
export const DOC_OCTETS_MAX = 1024 * 1024;
export const reglages = { docOctetsMax: DOC_OCTETS_MAX };
const MESURE_MS = 1000;
const JOURNAL_ETAT_MAX = 50;

export { registre, etats, noterEdition, FENETRE_JOURNAL_MS };

const verrous = new Set<string>();

export function docsLive(): number {
  let n = 0;
  for (const id of Array.from(etats.keys())) {
    if (registre.isLive(id)) n += 1;
    else etats.delete(id);
  }
  return n;
}

export function admission(id: string): 'ok' | 'plein' {
  if (registre.isLive(id)) return registre.subscriberCount(id) >= ABONNES_MAX ? 'plein' : 'ok';
  return docsLive() >= DOCS_LIVE_MAX ? 'plein' : 'ok';
}

export function numeroBase(id: string): number | null {
  return etats.get(id)?.baseNumero ?? null;
}

async function assetsCache(pool: Pool, id: string, recharger: boolean): Promise<Set<string>> {
  const etat = etats.get(id);
  if (!etat) return new Set();
  if (!etat.assets || recharger) etat.assets = await assetsDuModele(pool, Number(id));
  return etat.assets;
}

function tailleDoc(id: string, doc: Y.Doc): number {
  const etat = etats.get(id);
  const maintenant = Date.now();
  if (etat?.taille && maintenant - etat.taille.instant < MESURE_MS) return etat.taille.octets;
  const octets = Y.encodeStateAsUpdate(doc).length;
  if (etat) etat.taille = { instant: maintenant, octets };
  return octets;
}

function compacter(pool: Pool, id: string, doc: Y.Doc): void {
  const etat = etats.get(id);
  if (!etat) return;
  const carte = doc.getMap(RACINE).toJSON() as Carte;
  const neuf = new Y.Doc();
  neuf.transact(() => {
    const m = neuf.getMap(RACINE);
    for (const [k, v] of Object.entries(carte)) m.set(k, v);
  }, 'db');
  const update = Y.encodeStateAsUpdate(neuf);
  neuf.destroy();
  const remplace = registre.remplacerDoc(pool, id, update);
  if (!remplace) return;
  etat.generation = crypto.randomUUID();
  const maintenant = Date.now();
  const octets = update.length;
  etat.taille = { instant: maintenant, octets };
  etat.derniereCompaction = octets > reglages.docOctetsMax ? maintenant : 0;
}

export type ResultatTraitement =
  | { ok: true; cles: string[]; journal: Array<{ u: string; c: string; t: number }> }
  | { ok: false; raison: string; compacte?: boolean };

export async function traiterUpdate(pool: Pool, id: string, octets: Uint8Array, userId: string, isExpired: () => boolean = () => false): Promise<ResultatTraitement> {
  if (!registre.isLive(id)) return { ok: false, raison: 'indisponible' };
  const doc = await registre.getDoc(pool, id);
  if (!etats.has(id)) return { ok: false, raison: 'indisponible' };
  if (tailleDoc(id, doc) > reglages.docOctetsMax) {
    const etat = etats.get(id)!;
    if (etat.derniereCompaction && Date.now() - etat.derniereCompaction < MESURE_MS) return { ok: false, raison: 'taille' };
    compacter(pool, id, doc);
    return { ok: false, raison: etats.get(id)!.taille!.octets > reglages.docOctetsMax ? 'taille' : 'compacte', compacte: true };
  }
  const generation = etats.get(id)!.generation;
  let verdict = validerUpdateModele(doc, octets, { assets: await assetsCache(pool, id, false) });
  if (!verdict.ok && verdict.raison === 'valeur') {
    const connus = etats.get(id)?.assets?.size ?? 0;
    const frais = await assetsCache(pool, id, true);
    if (frais.size !== connus) verdict = validerUpdateModele(doc, octets, { assets: frais });
  }
  if (!verdict.ok) return { ok: false, raison: verdict.raison };
  if (!registre.isLive(id) || etats.get(id)?.generation !== generation) return { ok: false, raison: 'compacte' };
  if (isExpired()) return { ok: false, raison: 'indisponible' };
  registre.applyRemoteUpdate(pool, id, octets, userId);
  const etat = etats.get(id);
  if (etat?.taille) etat.taille.octets += octets.length;
  const journal = noterEdition(id, userId, verdict.cles);
  return { ok: true, cles: verdict.cles, journal };
}

export async function journalNomme(pool: Pool, id: string): Promise<Array<{ userId: string; nom: string | null; cle: string; at: number }>> {
  const etat = etats.get(id);
  if (!etat) return [];
  const dernieres = etat.journal.slice(-JOURNAL_ETAT_MAX);
  const ids = Array.from(new Set(dernieres.map((e) => e.u)));
  const noms = new Map<string, string>();
  if (ids.length > 0) {
    try {
      const { rows } = await pool.query('SELECT id, full_name FROM users WHERE id = ANY($1::uuid[])', [ids]);
      for (const r of rows) noms.set(String(r.id), r.full_name);
    } catch (err: any) {
      logger.warn('[modeleCollab] journal names failed', { id, err: err?.message });
    }
  }
  return dernieres.map((e) => ({ userId: e.u, nom: noms.get(e.u) ?? null, cle: e.c, at: e.t }));
}

export interface EtatRejoindre {
  update: Buffer;
  numero: number;
  generation: string;
  contenuBase: any;
  journal: Array<{ userId: string; nom: string | null; cle: string; at: number }>;
}

export async function etatPourRejoindre(pool: Pool, id: string, doc: Y.Doc): Promise<EtatRejoindre> {
  const etat = etats.get(id);
  if (!etat) throw Object.assign(new Error('etat indisponible'), { code: 'indisponible' });
  return {
    update: registre.encodeState(doc),
    numero: etat.baseNumero,
    generation: etat.generation,
    contenuBase: etat.contenuBase,
    journal: await journalNomme(pool, id),
  };
}

export type ResultatEnregistrement =
  | { statut: 'creee'; numero: number; contenu: any; modele: any }
  | { statut: 'inchangee'; modele: any }
  | { statut: 'obsolete' }
  | { statut: 'en_cours' }
  | { statut: 'depassee'; derniere: number; rebase: { numero: number; contenu: any; update: Uint8Array } | null };

async function derniereRevision(pool: Pool, templateId: number): Promise<{ numero: number; contenu: any } | null> {
  const { rows } = await pool.query(
    'SELECT numero, contenu FROM report_template_revisions WHERE template_id = $1 ORDER BY numero DESC LIMIT 1',
    [templateId],
  );
  return rows[0] ?? null;
}

async function rebaser(pool: Pool, id: string): Promise<{ numero: number; contenu: any; update: Uint8Array } | null> {
  const etat = etats.get(id);
  if (!etat) return null;
  const derniere = await derniereRevision(pool, Number(id));
  if (!derniere) return null;
  await registre.getDoc(pool, id);
  const baseAvant = aplatir(etat.contenuBase);
  const carteDerniere = aplatir(derniere.contenu);
  const update = await registre.edit(pool, id, null, (d) => {
    const carte = d.getMap(RACINE);
    const fusion = purgerCarte(fusion3(baseAvant, carte.toJSON() as Carte, carteDerniere));
    etat.baseNumero = derniere.numero;
    etat.contenuBase = derniere.contenu;
    etat.meta = { format: derniere.contenu?.format, version: derniere.contenu?.version, rendu: derniere.contenu?.rendu };
    etat.assets = null;
    for (const k of Array.from(carte.keys())) if (!(k in fusion)) carte.delete(k);
    for (const [k, v] of Object.entries(fusion)) {
      if (JSON.stringify(carte.get(k)) !== JSON.stringify(v)) carte.set(k, v);
    }
  });
  etat.taille = null;
  return { numero: derniere.numero, contenu: derniere.contenu, update };
}

export async function enregistrer(
  pool: Pool,
  id: string,
  options: { baseNumero: number; userId: string; ip: string | null },
): Promise<ResultatEnregistrement> {
  if (verrous.has(id)) return { statut: 'en_cours' };
  verrous.add(id);
  try {
    const etat = etats.get(id);
    if (!etat || !registre.isLive(id)) return { statut: 'obsolete' };
    if (options.baseNumero !== etat.baseNumero) {
      const derniere = await derniereRevision(pool, Number(id));
      return { statut: 'depassee', derniere: derniere?.numero ?? etat.baseNumero, rebase: null };
    }
    const doc = await registre.getDoc(pool, id);
    const carte = purgerCarte(doc.getMap(RACINE).toJSON() as Carte);
    const contenu = normaliserHauteurs(reconstituer(carte, etat.meta));
    const instantane = {
      journal: etat.journal.slice(),
      contributeurs: new Map(Array.from(etat.contributeurs, ([u, cles]) => [u, new Set(cles)] as [string, Set<string>])),
      serial: registreSerialisable(etat),
      sequences: new Map(etat.sequences),
    };
    const collaboration = {
      base_numero: etat.baseNumero,
      contributeurs: Array.from(instantane.contributeurs, ([user_id, cles]) => ({ user_id, champs: Array.from(cles) })),
      champs_modifies: champsModifies(aplatir(etat.contenuBase), aplatir(contenu)),
      tronque: etat.tronque,
    };
    let modele: any;
    try {
      modele = await reviserModele(pool, Number(id), {
        contenu, baseNumero: etat.baseNumero, userId: options.userId, ip: options.ip, collaboration,
      });
    } catch (err) {
      if (err instanceof ErreurModeleStore && err.code === 'revision_depassee') {
        const rebase = await rebaser(pool, id);
        return { statut: 'depassee', derniere: (err.details as any)?.derniere ?? rebase?.numero ?? etat.baseNumero, rebase };
      }
      throw err;
    }
    if (modele.inchangee) return { statut: 'inchangee', modele };
    const numero: number = modele.revision.numero;
    etat.baseNumero = numero;
    etat.contenuBase = modele.revision.contenu;
    etat.assets = null;
    const couverts = new Set(instantane.journal);
    etat.journal = etat.journal.filter((e) => !couverts.has(e));
    for (const [u, cles] of instantane.contributeurs) {
      const restant = etat.contributeurs.get(u);
      if (!restant) continue;
      for (const c of cles) {
        if (etat.sequences.get(c) === instantane.sequences.get(c)) restant.delete(c);
      }
      if (restant.size === 0) etat.contributeurs.delete(u);
    }
    if (etat.contributeurs.size === 0) etat.tronque = false;
    pool.query(
      'UPDATE report_template_drafts SET base_numero = $2 WHERE template_id = $1 AND base_numero < $2',
      [Number(id), numero],
    ).catch((err: any) => logger.warn('[modeleCollab] draft base update failed', { id, err: err?.message }));
    return { statut: 'creee', numero, contenu: modele.revision.contenu, modele };
  } finally {
    verrous.delete(id);
  }
}
