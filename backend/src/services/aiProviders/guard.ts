import type { Pool } from 'pg';

const { auditCritical } = require('../../middleware/auth');

export type ProviderClass = 'internal' | 'external';

export interface GuardInput {
  providerClass?: string;
  providerEnabled?: boolean;
  caseAiExternalAllowed?: boolean;
  caseConfidential?: boolean;
}

export interface GuardVerdict {
  allowed: boolean;
  reason: string;
}

export interface CaseAiFlags {
  ai_external_allowed: boolean;
  confidential: boolean;
}

export class AiProviderForbiddenError extends Error {
  readonly code = 'AI_PROVIDER_FORBIDDEN';
  constructor(reason: string) {
    super(reason);
    this.name = 'AiProviderForbiddenError';
  }
}

export function canUseProvider(input: GuardInput): GuardVerdict {
  const { providerClass, providerEnabled, caseAiExternalAllowed, caseConfidential } = input || {};
  if (providerEnabled !== true) return { allowed: false, reason: 'Fournisseur desactive' };
  if (providerClass === 'internal') return { allowed: true, reason: 'Fournisseur interne' };
  if (providerClass !== 'external') return { allowed: false, reason: 'Classe de fournisseur inconnue' };
  if (caseConfidential !== false) return { allowed: false, reason: 'Affaire confidentielle : fournisseur externe interdit' };
  if (caseAiExternalAllowed !== true) return { allowed: false, reason: 'Fournisseur externe non autorise pour cette affaire' };
  return { allowed: true, reason: 'Fournisseur externe autorise pour cette affaire' };
}

export async function loadCaseAiFlags(pool: Pick<Pool, 'query'>, caseId: string): Promise<CaseAiFlags> {
  const r = await pool.query(
    'SELECT ai_external_allowed, ai_confidential FROM cases WHERE id = $1',
    [caseId],
  );
  if (!r.rows || r.rows.length === 0) return { ai_external_allowed: false, confidential: true };
  const row = r.rows[0];
  return {
    ai_external_allowed: row.ai_external_allowed === true,
    confidential: row.ai_confidential !== false,
  };
}

export async function assertProviderAllowed(
  pool: Pick<Pool, 'query'>,
  caseId: string,
  provider: { class: string; enabled: boolean },
): Promise<void> {
  const flags = await loadCaseAiFlags(pool, caseId);
  const verdict = canUseProvider({
    providerClass: provider && provider.class,
    providerEnabled: provider && provider.enabled,
    caseAiExternalAllowed: flags.ai_external_allowed,
    caseConfidential: flags.confidential,
  });
  if (!verdict.allowed) throw new AiProviderForbiddenError(verdict.reason);
}

function texte(v: unknown, max: number): string | null {
  return typeof v === 'string' ? v.slice(0, max) : null;
}

function entier(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) && v >= 0 ? Math.trunc(v) : null;
}

export interface ExternalCallAudit {
  userId: string | null;
  caseId: string;
  provider: string;
  model: string;
  promptTokens?: number;
  completionTokens?: number;
  ip?: string | null;
  phase?: 'start' | 'end';
}

export async function auditExternalCall(call: ExternalCallAudit, db?: Pick<Pool, 'query'>): Promise<void> {
  await auditCritical(
    db,
    call.userId,
    call.phase === 'start' ? 'ai_external_call_start' : 'ai_external_call',
    'case',
    call.caseId,
    {
      provider: texte(call.provider, 120),
      model: texte(call.model, 120),
      prompt_tokens: entier(call.promptTokens),
      completion_tokens: entier(call.completionTokens),
    },
    call.ip ?? null,
  );
}

export interface ExternalProbeAudit {
  userId: string | null;
  providerId: string;
  kind: string;
  ip?: string | null;
}

export async function auditExternalProbe(call: ExternalProbeAudit, db?: Pick<Pool, 'query'>): Promise<void> {
  await auditCritical(
    db,
    call.userId,
    'ai_external_probe',
    'ai_provider',
    call.providerId,
    { provider: texte(call.providerId, 120), kind: texte(call.kind, 40) },
    call.ip ?? null,
  );
}
