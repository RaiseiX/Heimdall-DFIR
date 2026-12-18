export const MAX_ECRITURES_HEURE = 30;
export const FENETRE_MS = 3600 * 1000;
const MAX_UTILISATEURS = 10000;

const journal = new Map<string, number[]>();

export const MAX_APERCUS_HEURE = 20;
export const MAX_APERCUS_SIMULTANES = 2;

export const MAX_IMPORTS_SIMULTANES = 2;
export const MAX_REFUS_IMPORT_HEURE = 60;

const journalRefus = new Map<string, number[]>();

export const MAX_EXPORTS_HEURE = 60;

const journalExports = new Map<string, number[]>();

const importsEnCours = new Set<string>();
const apercusEnCours = new Set<string>();
const journalApercus = new Map<string, number[]>();

export function reinitialiserLimite(): void {
  journal.clear();
  apercusEnCours.clear();
  importsEnCours.clear();
  journalApercus.clear();
  journalRefus.clear();
  journalExports.clear();
}

export type ReservationApercu =
  | { ok: true; liberer: () => void }
  | { ok: false; code: 'apercu_en_cours' | 'limite_horaire'; retryAfter: number };

export function reserverApercu(userId: string, maintenant: number = Date.now()): ReservationApercu {
  if (apercusEnCours.has(userId) || apercusEnCours.size >= MAX_APERCUS_SIMULTANES) {
    return { ok: false, code: 'apercu_en_cours', retryAfter: 5 };
  }
  const debut = maintenant - FENETRE_MS;
  const recents = (journalApercus.get(userId) ?? []).filter((t) => t > debut);
  if (recents.length >= MAX_APERCUS_HEURE) {
    journalApercus.set(userId, recents);
    return { ok: false, code: 'limite_horaire', retryAfter: Math.max(1, Math.ceil((recents[0] + FENETRE_MS - maintenant) / 1000)) };
  }
  recents.push(maintenant);
  journalApercus.delete(userId);
  journalApercus.set(userId, recents);
  if (journalApercus.size > MAX_UTILISATEURS) {
    const plusAncien = journalApercus.keys().next().value;
    if (plusAncien !== undefined) journalApercus.delete(plusAncien);
  }
  apercusEnCours.add(userId);
  let libere = false;
  return {
    ok: true,
    liberer: () => {
      if (libere) return;
      libere = true;
      apercusEnCours.delete(userId);
    },
  };
}

export function reserverEcriture(userId: string, maintenant: number = Date.now()): { ok: boolean; retryAfter: number } {
  const debut = maintenant - FENETRE_MS;
  const recents = (journal.get(userId) ?? []).filter((t) => t > debut);
  if (recents.length >= MAX_ECRITURES_HEURE) {
    journal.set(userId, recents);
    return { ok: false, retryAfter: Math.max(1, Math.ceil((recents[0] + FENETRE_MS - maintenant) / 1000)) };
  }
  recents.push(maintenant);
  journal.delete(userId);
  journal.set(userId, recents);
  if (journal.size > MAX_UTILISATEURS) {
    const plusAncien = journal.keys().next().value;
    if (plusAncien !== undefined) journal.delete(plusAncien);
  }
  return { ok: true, retryAfter: 0 };
}

export type ReservationImport =
  | { ok: true; liberer: () => void }
  | { ok: false; code: 'import_en_cours'; retryAfter: number };

export function reserverImport(userId: string): ReservationImport {
  if (importsEnCours.has(userId) || importsEnCours.size >= MAX_IMPORTS_SIMULTANES) {
    return { ok: false, code: 'import_en_cours', retryAfter: 5 };
  }
  importsEnCours.add(userId);
  let libere = false;
  return {
    ok: true,
    liberer: () => {
      if (libere) return;
      libere = true;
      importsEnCours.delete(userId);
    },
  };
}

export function rembourserEcriture(userId: string): void {
  const recents = journal.get(userId);
  if (!recents || recents.length === 0) return;
  recents.pop();
  if (recents.length === 0) journal.delete(userId);
}

export function noterRefusImport(userId: string, maintenant: number = Date.now()): { ok: boolean; retryAfter: number } {
  const debut = maintenant - FENETRE_MS;
  const recents = (journalRefus.get(userId) ?? []).filter((t) => t > debut);
  if (recents.length >= MAX_REFUS_IMPORT_HEURE) {
    journalRefus.set(userId, recents);
    return { ok: false, retryAfter: Math.max(1, Math.ceil((recents[0] + FENETRE_MS - maintenant) / 1000)) };
  }
  recents.push(maintenant);
  journalRefus.delete(userId);
  journalRefus.set(userId, recents);
  if (journalRefus.size > MAX_UTILISATEURS) {
    const plusAncien = journalRefus.keys().next().value;
    if (plusAncien !== undefined) journalRefus.delete(plusAncien);
  }
  return { ok: true, retryAfter: 0 };
}

export function reserverExport(userId: string, maintenant: number = Date.now()): { ok: boolean; retryAfter: number } {
  const debut = maintenant - FENETRE_MS;
  const recents = (journalExports.get(userId) ?? []).filter((t) => t > debut);
  if (recents.length >= MAX_EXPORTS_HEURE) {
    journalExports.set(userId, recents);
    return { ok: false, retryAfter: Math.max(1, Math.ceil((recents[0] + FENETRE_MS - maintenant) / 1000)) };
  }
  recents.push(maintenant);
  journalExports.delete(userId);
  journalExports.set(userId, recents);
  if (journalExports.size > MAX_UTILISATEURS) {
    const plusAncien = journalExports.keys().next().value;
    if (plusAncien !== undefined) journalExports.delete(plusAncien);
  }
  return { ok: true, retryAfter: 0 };
}
