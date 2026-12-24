import * as Y from 'yjs';
import { Pool } from 'pg';
import { loadDraft, saveDraft } from './reportDraftStore';
import { createDocRegistry } from './yDocRegistry';
import { brancherRetourBrouillon } from './reportRevue';
import { CLES_MISE_EN_PAGE } from './reportCanonique';
import { draftLayout, keysWithContent } from './reportCustomSections';
import { CLES_SECTIONS, migrerBrouillon } from './reportDraftMigration';
import { assurerVersionInitiale, dernierSeq, sauvegarderAvecJournal, EntreeJournal } from './reportHistoryStore';
import logger from '../config/logger';
import { depasse, estErreurQuota, lireUsage, plafondOctets, seuilEdition, tracerQuota } from './reportHistoryQuota';
import { Bloc, FRAGMENT, blocsVersTexte, contientIa, lireBlocs } from './reportRichText';

function instantane(doc: Y.Doc): Record<string, string> {
  const snap: Record<string, string> = {};
  for (const cle of keysWithContent(doc, CLES_SECTIONS, FRAGMENT)) snap[cle] = blocsVersTexte(lireBlocs(doc.getXmlFragment(FRAGMENT(cle))));
  return snap;
}

async function persister(pool: Pool, caseId: string, doc: Y.Doc, journal?: EntreeJournal[]): Promise<void> {
  const ydoc = Y.encodeStateAsUpdate(doc);
  const snapshot = instantane(doc);
  if (!journal || journal.length === 0) {
    await saveDraft(pool, caseId, Buffer.from(ydoc), snapshot);
    return;
  }
  await sauvegarderAvecJournal(pool, caseId, {
    sauver: (db) => saveDraft(db, caseId, Buffer.from(ydoc), snapshot),
    entries: journal,
    ydoc,
  });
}

const registre = createDocRegistry({
  async load(pool: Pool, caseId: string) {
    const doc = new Y.Doc();
    const persisted = await loadDraft(pool, caseId);
    if (persisted) Y.applyUpdate(doc, new Uint8Array(persisted), 'db');
    if (migrerBrouillon(doc) && persisted) await persister(pool, caseId, doc);
    try {
      await assurerVersionInitiale(pool, caseId, doc);
    } catch (err: any) {
      logger.error('[reportDraft] initial version failed, document refused', { caseId, err: err?.message });
      doc.destroy();
      throw Object.assign(new Error('Historique du rapport indisponible.'), { code: 'historique_indisponible' });
    }
    return doc;
  },
  async save(pool: Pool, caseId: string, doc: Y.Doc, meta, journal?: EntreeJournal[]) {
    try {
      await persister(pool, caseId, doc, journal);
    } catch (err: any) {
      if (estErreurQuota(err)) {
        await tracerQuota(pool, caseId, meta.essaiFinal ? 'report_write_loss_risk' : 'report_write_refused_quota', {
          usage: err.usage, plafond: err.plafond, entrees: journal?.length ?? 0, auteur: meta.auteur,
        });
      }
      throw err;
    }
  },
  async lirePersiste(pool: Pool, caseId: string) {
    const client = await pool.connect();
    try {
      await client.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');
      const persisted = await loadDraft(client as any, caseId);
      const logSeq = await dernierSeq(client as any, caseId);
      await client.query('COMMIT');
      const doc = new Y.Doc();
      try {
        if (persisted) Y.applyUpdate(doc, new Uint8Array(persisted), 'db');
        migrerBrouillon(doc);
        return { ydoc: Y.encodeStateAsUpdate(doc), logSeq };
      } finally {
        doc.destroy();
      }
    } catch (err) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw err;
    } finally {
      client.release();
    }
  },
}, { label: 'reportDraft' });

export interface Brouillon {
  blocs: Record<string, Bloc[]>;
  texte: Record<string, string>;
  iaUtilisee: boolean;
  iaNonValidee: Record<string, boolean>;
  modeleIa: string | null;
  modificationsExclues?: boolean;
  miseEnPage?: Record<string, boolean>;
}

function premierModele(blocs: Bloc[]): string | null {
  let trouve: string | null = null;
  const parcourir = (liste: Bloc[]): void => {
    for (const b of liste) {
      if (trouve) return;
      const spans = b.type === 'paragraph' || b.type === 'heading' ? [b.spans]
        : b.type === 'table' ? b.rows.flatMap((r) => r.cells) : [];
      for (const s of spans.flat()) if (s.ia) { trouve = s.ia; return; }
      if (b.type === 'bulletList' || b.type === 'orderedList') b.items.forEach(parcourir);
      else if (b.type === 'taskList') b.items.forEach((it) => parcourir(it.blocs));
      else if (b.type === 'blockquote' || b.type === 'callout') parcourir(b.blocs);
    }
  };
  parcourir(blocs);
  return trouve;
}

export async function lireBrouillon(pool: Pool, caseIdBrut: string): Promise<Brouillon> {
  const caseId = String(caseIdBrut).toLowerCase();
  let modificationsExclues = false;
  if (registre.isLive(caseId)) {
    try {
      await registre.flush(pool, caseId);
    } catch (err) {
      if (!estErreurQuota(err)) throw err;
      modificationsExclues = true;
    }
  }
  const doc = new Y.Doc();
  try {
    const persisted = await loadDraft(pool, caseId);
    if (persisted) Y.applyUpdate(doc, new Uint8Array(persisted), 'db');
    migrerBrouillon(doc);
    const blocs: Record<string, Bloc[]> = {};
    const texte: Record<string, string> = {};
    const iaNonValidee: Record<string, boolean> = {};
    let modeleIa: string | null = null;
    for (const cle of keysWithContent(doc, CLES_SECTIONS, FRAGMENT)) {
      const lus = lireBlocs(doc.getXmlFragment(FRAGMENT(cle)));
      blocs[cle] = lus;
      texte[cle] = blocsVersTexte(lus);
      iaNonValidee[cle] = contientIa(lus);
      if (!modeleIa) modeleIa = premierModele(lus);
    }
    const meta = doc.getMap('meta');
    if (!modeleIa) {
      const valeur = meta.get('ia_modele');
      if (typeof valeur === 'string' && valeur) modeleIa = valeur;
    }
    const miseEnPage: Record<string, boolean> = {};
    for (const cle of CLES_MISE_EN_PAGE) miseEnPage[cle] = meta.get(cle) === true;
    return { blocs, texte, iaUtilisee: meta.get('ia_utilisee') === true, iaNonValidee, modeleIa, miseEnPage, ...draftLayout(meta), ...(modificationsExclues ? { modificationsExclues } : {}) };
  } finally {
    doc.destroy();
  }
}

brancherRetourBrouillon(registre.surDocModifie);

export const getDoc = registre.getDoc;
export const acquireDoc = registre.acquireDoc;
export const releaseDoc = registre.releaseDoc;
export const addSubscriber = registre.addSubscriber;
export const encodeState = registre.encodeState;
export const applyRemoteUpdate = registre.applyRemoteUpdate;
export const appliquerUpdateAudite = registre.appliquerUpdateAudite;
export const editerAudite = registre.editerAudite;
export const geler = registre.geler;
export const flush = registre.flush;
export const quotaAtteint = registre.quotaAtteint;

const usages = new Map<string, { instant: number; promesse: Promise<number> }>();
const USAGE_TTL_MS = 2000;

export async function quotaDepasse(pool: Pool, caseIdBrut: string): Promise<boolean> {
  const caseId = String(caseIdBrut).toLowerCase();
  if (registre.quotaAtteint(caseId)) return true;
  const maintenant = Date.now();
  let mesure = usages.get(caseId);
  if (!mesure || maintenant - mesure.instant >= USAGE_TTL_MS) {
    mesure = { instant: maintenant, promesse: lireUsage(pool, caseId) };
    usages.set(caseId, mesure);
    mesure.promesse.catch(() => { if (usages.get(caseId) === mesure) usages.delete(caseId); });
  }
  return depasse(await mesure.promesse, 0, seuilEdition());
}

export async function tracerRefusEdition(pool: Pool, caseIdBrut: string, userId: string | null): Promise<void> {
  const caseId = String(caseIdBrut).toLowerCase();
  await tracerQuota(pool, caseId, 'report_write_refused_quota', async () => ({
    usage: await lireUsage(pool, caseId), plafond: plafondOctets(), seuil: seuilEdition(), origine: 'edition',
  }), userId);
}

export async function flushOuPersiste(pool: Pool, caseIdBrut: string): Promise<boolean> {
  try {
    await registre.flush(pool, String(caseIdBrut).toLowerCase());
    return false;
  } catch (err) {
    if (estErreurQuota(err)) return true;
    throw err;
  }
}

export async function tracerRefusLiaison(pool: Pool, caseIdBrut: string, userId: string | null): Promise<void> {
  const caseId = String(caseIdBrut).toLowerCase();
  await tracerQuota(pool, caseId, 'report_write_refused_quota', async () => ({
    usage: await lireUsage(pool, caseId), plafond: plafondOctets(), seuil: seuilEdition(), origine: 'liaison',
  }), userId);
}
export const surJournalEcrit = registre.surJournalEcrit;
export const surQuotaRefuse = registre.surQuotaRefuse;
export const subscriberCount = registre.subscriberCount;
