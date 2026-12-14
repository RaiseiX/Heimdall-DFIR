import logger from '../config/logger';

export type Queryable = { query: (sql: string, params?: any[]) => Promise<{ rows: any[] }> };

export const PLAFOND_DEFAUT_OCTETS = 200 * 1024 * 1024;
export const PLANCHER_PLAFOND_OCTETS = 1024 * 1024;
export const MARGE_EDITION = 0.95;
export const SURCOUT_JOURNAL_OCTETS = 200;
export const SURCOUT_VERSION_OCTETS = 300;
export const SURCOUT_LIAISON_OCTETS = 150;
export const VERSIONS_MANUELLES_MAX = 500;
const ALERTE_INTERVALLE_MS = 60_000;

const dernieresAlertes = new Map<string, number>();
const dernieresTraces = new Map<string, number>();
const TRACE_INTERVALLE_MS = 60_000;
const valeursSignalees = new Set<string>();
let plancherPlafond = PLANCHER_PLAFOND_OCTETS;

export function reglerPlancherPlafond(n: number): void {
  plancherPlafond = n;
}

export class ErreurQuota extends Error {
  code = 'quota';
  usage: number;
  plafond: number;
  constructor(usage: number, plafond: number) {
    super("Quota d'historique du rapport atteint pour ce dossier.");
    this.usage = usage;
    this.plafond = plafond;
  }
}

export class ErreurVersionsMax extends Error {
  code = 'versions_max';
  constructor() {
    super(`Nombre maximal de versions manuelles atteint (${VERSIONS_MANUELLES_MAX}).`);
  }
}

export function plafondOctets(): number {
  const brut = process.env.REPORT_HISTORY_QUOTA_BYTES;
  if (brut === undefined || brut === '') return PLAFOND_DEFAUT_OCTETS;
  if (/^[0-9]{1,15}$/.test(brut)) {
    const valeur = Number(brut);
    if (Number.isSafeInteger(valeur) && valeur >= plancherPlafond) return valeur;
  }
  if (!valeursSignalees.has(brut)) {
    valeursSignalees.add(brut);
    logger.error('[reportHistory] REPORT_HISTORY_QUOTA_BYTES invalide, plafond par defaut utilise', {
      valeur: brut.slice(0, 40), plancher: plancherPlafond, defaut: PLAFOND_DEFAUT_OCTETS,
    });
  }
  return PLAFOND_DEFAUT_OCTETS;
}

export function seuilEdition(): number {
  return Math.floor(plafondOctets() * MARGE_EDITION);
}

export function depasse(usage: number, ajout: number, limite: number): boolean {
  return usage + ajout > limite;
}

export async function lireUsage(db: Queryable, caseId: string): Promise<number> {
  const { rows } = await db.query('SELECT bytes::text AS bytes FROM report_history_usage WHERE case_id = $1', [caseId]);
  return rows.length ? Number(rows[0].bytes) : 0;
}

export function alerterQuota(caseId: string, usage: number, plafond: number): void {
  const maintenant = Date.now();
  const derniere = dernieresAlertes.get(caseId) ?? 0;
  if (maintenant - derniere < ALERTE_INTERVALLE_MS) return;
  dernieresAlertes.set(caseId, maintenant);
  logger.warn('[reportHistory] quota atteint, ecritures du rapport refusees', { caseId, usage, plafond });
}

export async function verifierQuota(db: Queryable, caseId: string, ajout = 0): Promise<number> {
  const usage = await lireUsage(db, caseId);
  const plafond = plafondOctets();
  if (depasse(usage, ajout, plafond)) {
    alerterQuota(caseId, usage, plafond);
    throw new ErreurQuota(usage, plafond);
  }
  return usage;
}

export function estErreurQuota(err: unknown): err is ErreurQuota {
  return Boolean(err) && typeof err === 'object' && (err as any).code === 'quota';
}

export async function tracerQuota(
  db: any,
  caseId: string,
  action: 'report_write_refused_quota' | 'report_write_loss_risk',
  details: Record<string, unknown> | (() => Promise<Record<string, unknown>> | Record<string, unknown>),
  userId: string | null = null,
): Promise<boolean> {
  const cle = `${action}:${caseId}`;
  const maintenant = Date.now();
  const derniere = dernieresTraces.get(cle) ?? 0;
  if (maintenant - derniere < TRACE_INTERVALLE_MS) return false;
  dernieresTraces.set(cle, maintenant);
  try {
    const { auditCritical } = require('../middleware/auth');
    const corps = typeof details === 'function' ? await details() : details;
    await auditCritical(db, userId, action, 'case', caseId, { case_id: caseId, ...corps }, null);
    return true;
  } catch (err: any) {
    dernieresTraces.delete(cle);
    logger.error('[reportHistory] audit du refus de quota en echec', { caseId, action, err: err?.message });
    return false;
  }
}
