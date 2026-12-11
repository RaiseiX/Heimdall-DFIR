import * as Y from 'yjs';
import { Pool } from 'pg';
import { loadDraft, saveDraft } from './reportDraftStore';
import { createDocRegistry } from './yDocRegistry';
import { CLES_SECTIONS, migrerBrouillon } from './reportDraftMigration';
import { Bloc, FRAGMENT, blocsVersTexte, contientIa, lireBlocs } from './reportRichText';

function instantane(doc: Y.Doc): Record<string, string> {
  const snap: Record<string, string> = {};
  for (const cle of CLES_SECTIONS) snap[cle] = blocsVersTexte(lireBlocs(doc.getXmlFragment(FRAGMENT(cle))));
  return snap;
}

async function persister(pool: Pool, caseId: string, doc: Y.Doc): Promise<void> {
  await saveDraft(pool, caseId, Buffer.from(Y.encodeStateAsUpdate(doc)), instantane(doc));
}

const registre = createDocRegistry({
  async load(pool: Pool, caseId: string) {
    const doc = new Y.Doc();
    const persisted = await loadDraft(pool, caseId);
    if (persisted) Y.applyUpdate(doc, new Uint8Array(persisted), 'db');
    if (migrerBrouillon(doc) && persisted) await persister(pool, caseId, doc);
    return doc;
  },
  async save(pool: Pool, caseId: string, doc: Y.Doc) {
    await persister(pool, caseId, doc);
  },
}, { label: 'reportDraft' });

export interface Brouillon {
  blocs: Record<string, Bloc[]>;
  texte: Record<string, string>;
  iaUtilisee: boolean;
  iaNonValidee: Record<string, boolean>;
  modeleIa: string | null;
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
      else if (b.type === 'blockquote') parcourir(b.blocs);
    }
  };
  parcourir(blocs);
  return trouve;
}

export async function lireBrouillon(pool: Pool, caseIdBrut: string): Promise<Brouillon> {
  const caseId = String(caseIdBrut).toLowerCase();
  if (registre.isLive(caseId)) await registre.flush(pool, caseId);
  const doc = new Y.Doc();
  try {
    const persisted = await loadDraft(pool, caseId);
    if (persisted) Y.applyUpdate(doc, new Uint8Array(persisted), 'db');
    migrerBrouillon(doc);
    const blocs: Record<string, Bloc[]> = {};
    const texte: Record<string, string> = {};
    const iaNonValidee: Record<string, boolean> = {};
    let modeleIa: string | null = null;
    for (const cle of CLES_SECTIONS) {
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
    return { blocs, texte, iaUtilisee: meta.get('ia_utilisee') === true, iaNonValidee, modeleIa };
  } finally {
    doc.destroy();
  }
}

export const getDoc = registre.getDoc;
export const acquireDoc = registre.acquireDoc;
export const releaseDoc = registre.releaseDoc;
export const addSubscriber = registre.addSubscriber;
export const encodeState = registre.encodeState;
export const applyRemoteUpdate = registre.applyRemoteUpdate;
export const flush = registre.flush;
export const subscriberCount = registre.subscriberCount;
