export const MAX_ECRITURES_HEURE = 30;
export const FENETRE_MS = 3600 * 1000;
const MAX_UTILISATEURS = 10000;

const journal = new Map<string, number[]>();

export function reinitialiserLimite(): void {
  journal.clear();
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
