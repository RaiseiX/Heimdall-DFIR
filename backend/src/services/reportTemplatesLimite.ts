export const MAX_ECRITURES_HEURE = 30;
export const FENETRE_MS = 3600 * 1000;
const MAX_UTILISATEURS = 10000;

const journal = new Map<string, number[]>();

export const MAX_APERCUS_HEURE = 20;
export const MAX_APERCUS_SIMULTANES = 2;

const apercusEnCours = new Set<string>();
const journalApercus = new Map<string, number[]>();

export function reinitialiserLimite(): void {
  journal.clear();
  apercusEnCours.clear();
  journalApercus.clear();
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
