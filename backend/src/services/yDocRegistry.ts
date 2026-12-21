import * as Y from 'yjs';
import { Pool } from 'pg';
import logger from '../config/logger';
import { appliquerEtResumer } from './reportUpdateResume';
import { dernierSeq, lierClient, lireLiaisons } from './reportHistoryStore';
import type { ApresJournal, ContexteApres, EntreeJournal, OrigineHistorique } from './reportHistoryStore';
import { estErreurQuota } from './reportHistoryQuota';

const CLIENTS_ID_ESSAIS = 8;
const STABILISATION_ESSAIS = 10;
const ECOUTEURS_REESSAIS_MAX = 3;
const ENTREE_OCTETS_MAX = 512 * 1024;
const UPDATE_VIDE = Y.encodeStateAsUpdate(new Y.Doc());
const cle = (id: string): string => String(id).toLowerCase();

export interface DocMeta { auteur: string | null; distant: boolean; essaiFinal?: boolean; }

export interface DocStore {
  load(pool: Pool, id: string): Promise<Y.Doc>;
  save(pool: Pool, id: string, doc: Y.Doc, meta: DocMeta, journal?: EntreeJournal[]): Promise<void>;
  lirePersiste?(pool: Pool, id: string): Promise<EtatGele>;
}

interface Entry {
  doc: Y.Doc;
  subscribers: number;
  saveTimer: NodeJS.Timeout | null;
  dirty: boolean;
  meta: DocMeta;
  tampon: EntreeJournal[];
  figees: number;
  file: Promise<unknown>;
  quota: boolean;
  essaiFinal: boolean;
  fenetre: FenetreEdition | null;
  modifie: boolean;
  auteurModif: string | null;
  ecouteursEnEchec: Set<EcouteurModification>;
  reessaisEcouteurs: number;
}

interface FenetreEdition {
  avant: Uint8Array;
  suivants: Uint8Array[];
}

const ORIGINE_EDITION_AUDITEE = Symbol('edition-auditee');

export interface OptionsEdit {
  clientIdNeuf?: boolean;
  surClientId?: (clientId: number) => void;
}

export interface OptionsEditionAuditee {
  userId: string | null;
  origine: Extract<OrigineHistorique, 'ia' | 'restauration' | 'editeur'>;
  nature: 'restauration' | 'remplissage_ia' | 'suggestion';
  carAjoutesAcceptes?: number;
  modele?: string | null;
  versionSource?: string | null;
  capturerAvant?: boolean;
  auditer?: ApresJournal;
}

export interface EtatGele { ydoc: Uint8Array; logSeq: string; modificationsExclues?: boolean; }

export interface ContexteModification { auteur: string | null; doc: Y.Doc; }

export type EcouteurModification = (pool: Pool, id: string, ctx: ContexteModification) => void | Promise<void>;

export type { ApresJournal, ContexteApres };

export interface DocRegistry {
  getDoc(pool: Pool, id: string): Promise<Y.Doc>;
  acquireDoc(pool: Pool, id: string): Promise<Y.Doc>;
  releaseDoc(pool: Pool, id: string): Promise<void>;
  addSubscriber(id: string): void;
  encodeState(doc: Y.Doc): Buffer;
  applyRemoteUpdate(pool: Pool, id: string, update: Uint8Array, auteur?: string | null): void;
  remplacerDoc(pool: Pool, id: string, update: Uint8Array): Y.Doc | null;
  appliquerUpdateAudite(pool: Pool, id: string, update: Uint8Array, options: { userId: string | null }): EntreeJournal | null;
  edit(pool: Pool, id: string, auteur: string | null, change: (doc: Y.Doc) => void, options?: OptionsEdit): Promise<Uint8Array>;
  editerAudite(pool: Pool, id: string, options: OptionsEditionAuditee, change: (doc: Y.Doc) => void): Promise<Uint8Array>;
  geler(pool: Pool, id: string): Promise<EtatGele>;
  flush(pool: Pool, id: string): Promise<void>;
  surJournalEcrit(ecouteur: (pool: Pool, id: string) => void): () => void;
  surQuotaRefuse(ecouteur: (pool: Pool, id: string) => void): () => void;
  surDocModifie(ecouteur: EcouteurModification): () => void;
  quotaAtteint(id: string): boolean;
  isLive(id: string): boolean;
  subscriberCount(id: string): number;
}

export function createDocRegistry(store: DocStore, { label, debounceMs = 2000 }: { label: string; debounceMs?: number }): DocRegistry {
  const registry = new Map<string, Entry>();
  const inflight = new Map<string, Promise<Entry>>();
  const ecouteursJournal = new Set<(pool: Pool, id: string) => void>();
  const ecouteursQuota = new Set<(pool: Pool, id: string) => void>();
  const ecouteursModification = new Set<EcouteurModification>();

  async function ensureEntry(pool: Pool, id: string): Promise<Entry> {
    const existing = registry.get(id);
    if (existing) return existing;
    let pending = inflight.get(id);
    if (!pending) {
      pending = (async () => {
        try {
          const doc = await store.load(pool, id);
          const entry: Entry = { doc, subscribers: 0, saveTimer: null, dirty: false, meta: { auteur: null, distant: false }, tampon: [], figees: 0, file: Promise.resolve(), quota: false, essaiFinal: false, fenetre: null, modifie: false, auteurModif: null, ecouteursEnEchec: new Set(), reessaisEcouteurs: 0 };
          registry.set(id, entry);
          return entry;
        } finally {
          inflight.delete(id);
        }
      })();
      inflight.set(id, pending);
    }
    return pending;
  }

  async function flushInterne(pool: Pool, id: string, entry: Entry): Promise<void> {
    if (entry.saveTimer) { clearTimeout(entry.saveTimer); entry.saveTimer = null; }
    if (!entry.dirty) return;
    entry.dirty = false;
    const modifie = entry.modifie;
    const auteurModif = entry.auteurModif;
    entry.modifie = false;
    const meta = { ...entry.meta, essaiFinal: entry.essaiFinal };
    entry.meta.distant = false;
    const journal = entry.tampon.slice().map(materialiser);
    entry.figees = journal.length;
    try {
      if (journal.length > 0) await store.save(pool, id, entry.doc, meta, journal);
      else await store.save(pool, id, entry.doc, meta);
      entry.tampon.splice(0, journal.length);
      entry.figees = 0;
      if (journal.length > 0) {
        for (const ecouteur of Array.from(ecouteursJournal)) {
          try { ecouteur(pool, id); } catch (err: any) {
            logger.warn(`[${label}] journal listener failed`, { id, err: err?.message });
          }
        }
      }
      entry.quota = false;
      entry.essaiFinal = false;
      const cibles = modifie
        ? Array.from(ecouteursModification)
        : Array.from(entry.ecouteursEnEchec).filter((e) => ecouteursModification.has(e));
      if (cibles.length > 0) {
        entry.ecouteursEnEchec = new Set();
        for (const ecouteur of cibles) {
          try { await ecouteur(pool, id, { auteur: auteurModif, doc: entry.doc }); } catch (err: any) {
            entry.ecouteursEnEchec.add(ecouteur);
            logger.error(`[${label}] modification listener failed`, { id, err: err?.message });
          }
        }
        if (entry.ecouteursEnEchec.size === 0) {
          entry.reessaisEcouteurs = 0;
        } else if (entry.reessaisEcouteurs < ECOUTEURS_REESSAIS_MAX) {
          entry.reessaisEcouteurs += 1;
          entry.dirty = true;
          scheduleSave(pool, id);
        } else {
          logger.error(`[${label}] modification listener abandoned after retries`, { id, tentatives: entry.reessaisEcouteurs + 1 });
          entry.ecouteursEnEchec = new Set();
          entry.reessaisEcouteurs = 0;
        }
      }
    } catch (err) {
      entry.figees = 0;
      entry.dirty = true;
      if (modifie) entry.modifie = true;
      entry.meta.distant = entry.meta.distant || meta.distant;
      if (estErreurQuota(err)) {
        entry.quota = true;
        const dejaEssaye = entry.essaiFinal;
        entry.essaiFinal = true;
        if (dejaEssaye) {
          logger.error(`[${label}] ecriture refusee au plafond apres dernier essai, risque de perte`, { id, tampon: entry.tampon.length });
        } else {
          scheduleSave(pool, id);
        }
        for (const ecouteur of Array.from(ecouteursQuota)) {
          try { ecouteur(pool, id); } catch (errEcouteur: any) {
            logger.warn(`[${label}] quota listener failed`, { id, err: errEcouteur?.message });
          }
        }
      } else {
        scheduleSave(pool, id);
      }
      throw err;
    }
  }

  function flush(pool: Pool, id: string): Promise<void> {
    const entry = registry.get(id);
    if (!entry) return Promise.resolve();
    const run = entry.file.then(() => flushInterne(pool, id, entry));
    entry.file = run.catch(() => undefined);
    return run;
  }

  function materialiser(e: EntreeJournal): EntreeJournal {
    if (!e.morceaux || e.morceaux.length < 2) return e;
    return { ...e, update: Y.mergeUpdates(e.morceaux) };
  }

  function fusionner(precedent: EntreeJournal, suivant: EntreeJournal): EntreeJournal {
    const morceaux = precedent.morceaux ?? [precedent.update];
    morceaux.push(suivant.update);
    return {
      ...precedent,
      morceaux,
      octets: (precedent.octets ?? precedent.update.length) + suivant.update.length,
      carAjoutes: precedent.carAjoutes + suivant.carAjoutes,
      carSupprimes: precedent.carSupprimes + suivant.carSupprimes,
      nbUpdates: precedent.nbUpdates + suivant.nbUpdates,
      finAt: suivant.finAt,
      validations: fusionnerValidations(precedent.validations, suivant.validations),
    };
  }

  function fusionnerValidations(a?: Record<string, number>, b?: Record<string, number>): Record<string, number> | undefined {
    if (!a && !b) return undefined;
    const sortie: Record<string, number> = { ...(a ?? {}) };
    for (const [k, v] of Object.entries(b ?? {})) sortie[k] = (sortie[k] ?? 0) + v;
    return sortie;
  }

  function memeCle(a: EntreeJournal, b: EntreeJournal): boolean {
    if (a.apres || b.apres) return false;
    if ((a.octets ?? a.update.length) + b.update.length > ENTREE_OCTETS_MAX) return false;
    return a.userId === b.userId
      && a.origine === b.origine
      && a.nature === b.nature
      && a.clientIds.join(',') === b.clientIds.join(',')
      && a.sections.join(',') === b.sections.join(',');
  }

  function scheduleSave(pool: Pool, id: string): void {
    const entry = registry.get(id);
    if (!entry) return;
    if (entry.saveTimer) clearTimeout(entry.saveTimer);
    entry.saveTimer = setTimeout(() => {
      flush(pool, id).then(() => {
        const current = registry.get(id);
        if (current && current.subscribers === 0 && !current.dirty && !current.saveTimer) registry.delete(id);
      }).catch((err) => {
        logger.warn(`[${label}] persist failed`, { id, err: err?.message });
      });
    }, debounceMs);
    entry.saveTimer.unref?.();
  }

  function markDirty(pool: Pool, entry: Entry, id: string, auteur: string | null | undefined): void {
    entry.dirty = true;
    entry.modifie = true;
    entry.auteurModif = auteur ?? null;
    if (auteur) entry.meta.auteur = auteur;
    scheduleSave(pool, id);
  }

  function liberer(entry: Entry, id: string): void {
    entry.subscribers = Math.max(0, entry.subscribers - 1);
    if (entry.subscribers === 0 && !entry.dirty && !entry.saveTimer) registry.delete(id);
  }

  function etatAvantEdition(fenetre: FenetreEdition): Uint8Array {
    const reconstruit = new Y.Doc();
    try {
      Y.applyUpdate(reconstruit, fenetre.avant, 'db');
      for (const u of fenetre.suivants) Y.applyUpdate(reconstruit, u, 'remote');
      return Y.encodeStateAsUpdate(reconstruit);
    } finally {
      reconstruit.destroy();
    }
  }

  function annulerEdition(pool: Pool, id: string, entry: Entry, fenetre: FenetreEdition, nouvelle: EntreeJournal): void {
    const ancien = entry.doc;
    const reconstruit = new Y.Doc();
    Y.applyUpdate(reconstruit, fenetre.avant, 'db');
    for (const u of fenetre.suivants) Y.applyUpdate(reconstruit, u, 'remote');
    entry.doc = reconstruit;
    ancien.destroy();
    const index = entry.tampon.indexOf(nouvelle);
    if (index >= 0) entry.tampon.splice(index, 1);
    entry.figees = 0;
    entry.quota = false;
    entry.essaiFinal = false;
    entry.dirty = entry.tampon.length > 0 || fenetre.suivants.length > 0;
    if (!entry.dirty && entry.saveTimer) { clearTimeout(entry.saveTimer); entry.saveTimer = null; }
    else if (entry.dirty) scheduleSave(pool, id);
  }

  async function reserverClientId(pool: Pool, id: string, entry: Entry, options: OptionsEditionAuditee): Promise<number> {
    for (let essai = 0; essai < CLIENTS_ID_ESSAIS; essai += 1) {
      const candidat = Math.floor(Math.random() * 0xffffffff) + 1;
      if (candidat === entry.doc.clientID || entry.doc.store.clients.has(candidat)) continue;
      if ((await lireLiaisons(pool, id, [candidat])).size > 0) continue;
      await lierClient(pool, id, candidat, {
        userId: options.userId, origine: options.origine, modele: options.modele ?? null, versionSource: options.versionSource ?? null,
      });
      return candidat;
    }
    throw new Error('clientID indisponible');
  }

  return {
    async getDoc(pool, idBrut) {
      return (await ensureEntry(pool, cle(idBrut))).doc;
    },
    async acquireDoc(pool, idBrut) {
      const entry = await ensureEntry(pool, cle(idBrut));
      entry.subscribers += 1;
      return entry.doc;
    },
    async releaseDoc(pool, idBrut) {
      const id = cle(idBrut);
      const entry = registry.get(id);
      if (!entry) return;
      entry.subscribers = Math.max(0, entry.subscribers - 1);
      if (entry.subscribers > 0) return;
      try {
        await flush(pool, id);
      } catch (err: any) {
        logger.warn(`[${label}] persist on release failed, kept in memory`, { id, err: err?.message });
        return;
      }
      if (entry.subscribers === 0 && !entry.dirty) registry.delete(id);
    },
    addSubscriber(idBrut) {
      const entry = registry.get(cle(idBrut));
      if (entry) entry.subscribers += 1;
    },
    encodeState(doc) {
      for (const entry of registry.values()) {
        if (entry.doc === doc && entry.fenetre) return Buffer.from(etatAvantEdition(entry.fenetre));
      }
      return Buffer.from(Y.encodeStateAsUpdate(doc));
    },
    applyRemoteUpdate(pool, idBrut, update, auteur = null) {
      const id = cle(idBrut);
      const entry = registry.get(id);
      if (!entry) return;
      Y.applyUpdate(entry.doc, update, 'remote');
      entry.meta.distant = true;
      markDirty(pool, entry, id, auteur);
    },
    remplacerDoc(pool, idBrut, update) {
      const id = cle(idBrut);
      const entry = registry.get(id);
      if (!entry) return null;
      const neuf = new Y.Doc();
      Y.applyUpdate(neuf, update, 'db');
      const ancien = entry.doc;
      entry.doc = neuf;
      ancien.destroy();
      markDirty(pool, entry, id, null);
      return neuf;
    },
    appliquerUpdateAudite(pool, idBrut, update, { userId }) {
      const id = cle(idBrut);
      const entry = registry.get(id);
      if (!entry) return null;
      const resume = appliquerEtResumer(entry.doc, update, 'remote', userId);
      const maintenant = new Date();
      const sections = [...resume.sections].sort();
      const clientIds = [...resume.clientIds].sort((a, b) => a - b);
      const validations = Object.keys(resume.validations).length > 0 ? resume.validations : undefined;
      const nouveau: EntreeJournal = {
        userId,
        origine: 'editeur',
        nature: resume.nature,
        sections,
        clientIds,
        carAjoutes: resume.carAjoutes,
        carSupprimes: resume.carSupprimes,
        nbUpdates: 1,
        debutAt: maintenant,
        finAt: maintenant,
        update,
        ...(validations && resume.nature === 'validation_ia' ? { validations } : {}),
      };
      const dernierIndex = entry.tampon.length - 1;
      if (dernierIndex >= entry.figees && dernierIndex >= 0 && memeCle(entry.tampon[dernierIndex], nouveau)) {
        entry.tampon[dernierIndex] = fusionner(entry.tampon[dernierIndex], nouveau);
      } else {
        entry.tampon.push(nouveau);
      }
      if (validations && resume.nature !== 'validation_ia') {
        entry.tampon.push({
          userId,
          origine: 'editeur',
          nature: 'validation_ia',
          sections: Object.keys(validations).sort(),
          clientIds,
          carAjoutes: 0,
          carSupprimes: 0,
          nbUpdates: 0,
          debutAt: maintenant,
          finAt: maintenant,
          update: UPDATE_VIDE,
          validations,
        });
      }
      entry.meta.distant = true;
      markDirty(pool, entry, id, userId);
      return nouveau;
    },
    async edit(pool, idBrut, auteur, change, options) {
      const id = cle(idBrut);
      const entry = await ensureEntry(pool, id);
      entry.subscribers += 1;
      const clientIdInitial = entry.doc.clientID;
      try {
        if (options?.clientIdNeuf) {
          let neuf = clientIdInitial;
          while (neuf === clientIdInitial) neuf = Math.floor(Math.random() * 0xffffffff) + 1;
          entry.doc.clientID = neuf;
          options.surClientId?.(neuf);
        }
        const before = Y.encodeStateVector(entry.doc);
        let modifie = false;
        const surModification = () => { modifie = true; };
        entry.doc.on('update', surModification);
        try {
          entry.doc.transact(() => change(entry.doc), 'server');
        } finally {
          entry.doc.off('update', surModification);
          entry.doc.clientID = clientIdInitial;
        }
        if (!modifie) return new Uint8Array(0);
        const update = Y.encodeStateAsUpdate(entry.doc, before);
        markDirty(pool, entry, id, auteur);
        await flush(pool, id);
        return update;
      } finally {
        liberer(entry, id);
      }
    },
    async editerAudite(pool, idBrut, options, change) {
      const id = cle(idBrut);
      const entry = await ensureEntry(pool, id);
      entry.subscribers += 1;
      try {
        const clientId = await reserverClientId(pool, id, entry, options);
        const run = entry.file.then(async () => {
          let stable = false;
          for (let essai = 0; essai < STABILISATION_ESSAIS && !stable; essai += 1) {
            await flushInterne(pool, id, entry);
            stable = !entry.dirty && entry.tampon.length === 0;
          }
          if (!stable) throw new Error('document instable');
          const etatAvant = Y.encodeStateAsUpdate(entry.doc);
          const avantYdoc = options.capturerAvant ? etatAvant : null;
          const clone = new Y.Doc();
          Y.applyUpdate(clone, etatAvant);
          clone.clientID = clientId;
          let update: Uint8Array | null = null;
          clone.on('update', (u: Uint8Array) => { update = update ? Y.mergeUpdates([update, u]) : u; });
          clone.transact(() => change(clone), 'server');
          clone.destroy();
          if (!update) return new Uint8Array(0);
          const octets: Uint8Array = update;
          const fenetre: FenetreEdition = { avant: etatAvant, suivants: [] };
          const collecter = (u: Uint8Array, origine: unknown) => {
            if (origine !== ORIGINE_EDITION_AUDITEE) fenetre.suivants.push(u);
          };
          const docEdite = entry.doc;
          docEdite.on('update', collecter);
          entry.fenetre = fenetre;
          let nouvelle: EntreeJournal;
          try {
            const resume = appliquerEtResumer(entry.doc, octets, ORIGINE_EDITION_AUDITEE, options.userId);
            const maintenant = new Date();
            const auditer = options.auditer;
            nouvelle = {
              userId: options.userId,
              origine: options.origine,
              nature: options.nature,
              sections: [...resume.sections].sort(),
              clientIds: [clientId],
              carAjoutes: resume.carAjoutes + (options.carAjoutesAcceptes ?? 0),
              carSupprimes: resume.carSupprimes,
              nbUpdates: 1,
              debutAt: maintenant,
              finAt: maintenant,
              update: octets,
              avantYdoc,
              ...(auditer ? { apres: auditer } : {}),
            };
            entry.tampon.push(nouvelle);
            markDirty(pool, entry, id, options.userId);
            try {
              await flushInterne(pool, id, entry);
            } catch (err: any) {
              if (estErreurQuota(err) || options.nature === 'suggestion') annulerEdition(pool, id, entry, fenetre, nouvelle);
              err.update = octets;
              throw err;
            }
          } finally {
            docEdite.off('update', collecter);
            entry.fenetre = null;
          }
          return octets;
        });
        entry.file = run.catch(() => undefined);
        return await run;
      } finally {
        liberer(entry, id);
      }
    },
    async geler(pool, idBrut) {
      const id = cle(idBrut);
      const entry = await ensureEntry(pool, id);
      entry.subscribers += 1;
      try {
        const run = entry.file.then(async () => {
          for (let essai = 0; essai < STABILISATION_ESSAIS; essai += 1) {
            try {
              await flushInterne(pool, id, entry);
            } catch (err) {
              if (estErreurQuota(err) && store.lirePersiste) {
                return { ...(await store.lirePersiste(pool, id)), modificationsExclues: true };
              }
              throw err;
            }
            const logSeq = await dernierSeq(pool, id);
            if (!entry.dirty && entry.tampon.length === 0) return { ydoc: Y.encodeStateAsUpdate(entry.doc), logSeq };
          }
          throw new Error('document instable');
        });
        entry.file = run.catch(() => undefined);
        return await run;
      } finally {
        liberer(entry, id);
      }
    },
    flush(pool, idBrut) {
      return flush(pool, cle(idBrut));
    },
    surJournalEcrit(ecouteur) {
      ecouteursJournal.add(ecouteur);
      return () => { ecouteursJournal.delete(ecouteur); };
    },
    surQuotaRefuse(ecouteur) {
      ecouteursQuota.add(ecouteur);
      return () => { ecouteursQuota.delete(ecouteur); };
    },
    surDocModifie(ecouteur) {
      ecouteursModification.add(ecouteur);
      return () => { ecouteursModification.delete(ecouteur); };
    },
    quotaAtteint(idBrut) {
      return registry.get(cle(idBrut))?.quota ?? false;
    },
    isLive(idBrut) {
      return registry.has(cle(idBrut));
    },
    subscriberCount(idBrut) {
      return registry.get(cle(idBrut))?.subscribers ?? 0;
    },
  };
}
