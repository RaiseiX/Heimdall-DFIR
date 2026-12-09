import type { Pool } from 'pg';
import type { AiProvider, AiCallContext } from './types';
import { AiProviderForbiddenError, canUseProvider } from './guard';
import { guardProvider, guardRegisteredProvider } from './guarded';
import { buildProviderFromRecord } from './factory';
import { getActiveProvider } from './registry';
import { classifyProviderUrl } from './urlClass';
import { getProvider, getDecryptedSecret } from '../aiProviderConfig';

declare const guardedBrand: unique symbol;

export type GuardedProvider = AiProvider & { readonly [guardedBrand]: true };

type Db = Pick<Pool, 'query'>;

const SECRETLESS_KINDS = new Set(['ollama']);

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export interface CaseAiBinding {
  provider: GuardedProvider;
  context: Readonly<AiCallContext>;
  local: boolean;
  defaultModel: string | null;
}

export async function resolveProvider(pool: Db, providerId: string): Promise<GuardedProvider> {
  const row = await getProvider(pool, providerId);
  if (!row) throw new AiProviderForbiddenError('Fournisseur introuvable');
  if (row.enabled !== true) throw new AiProviderForbiddenError('Fournisseur desactive');
  const verdict = classifyProviderUrl(row.kind, row.base_url);
  if (!verdict.ok) throw new AiProviderForbiddenError('URL de fournisseur refusee');
  return guardRow(pool, row);
}

async function guardRow(pool: Db, row: any, caseId?: string): Promise<GuardedProvider> {
  const secret = SECRETLESS_KINDS.has(row.kind) ? null : await getDecryptedSecret(pool, row.id);
  const connector = buildProviderFromRecord(
    { id: row.id, kind: row.kind, base_url: row.base_url, default_model: row.default_model },
    secret,
  );
  return guardProvider({
    provider: connector,
    record: { id: row.id, kind: row.kind, base_url: row.base_url, enabled: row.enabled },
    pool,
    caseId,
  }) as GuardedProvider;
}

export async function resolveActiveProvider(pool: Db, caseId?: string): Promise<GuardedProvider> {
  return guardRegisteredProvider({ provider: getActiveProvider(), pool, caseId }) as GuardedProvider;
}

export async function resolveForCase(pool: Db, context: AiCallContext): Promise<CaseAiBinding> {
  const c = context as Partial<AiCallContext> | undefined | null;
  if (!c || typeof c.caseId !== 'string' || !UUID_RE.test(c.caseId)) {
    throw new AiProviderForbiddenError('Contexte d\'affaire invalide');
  }
  if (typeof c.userId !== 'string' || c.userId === '') {
    throw new AiProviderForbiddenError('Utilisateur requis');
  }
  const frozen: Readonly<AiCallContext> = Object.freeze({ ...context });

  const res = await pool.query(
    'SELECT ai_provider_id, ai_external_allowed, ai_confidential FROM cases WHERE id = $1',
    [c.caseId],
  );
  const caseRow = res.rows && res.rows[0];
  if (!caseRow) throw new AiProviderForbiddenError('Affaire introuvable');

  if (caseRow.ai_provider_id == null) {
    return { provider: await resolveActiveProvider(pool, c.caseId), context: frozen, local: true, defaultModel: null };
  }

  const row = await getProvider(pool, caseRow.ai_provider_id);
  if (!row) throw new AiProviderForbiddenError('Fournisseur introuvable');
  if (row.enabled !== true) throw new AiProviderForbiddenError('Fournisseur desactive');
  if (row.kind === 'ollama') throw new AiProviderForbiddenError('Type de fournisseur non lie aux affaires');
  const verdict = classifyProviderUrl(row.kind, row.base_url);
  if (!verdict.ok) throw new AiProviderForbiddenError('URL de fournisseur refusee');

  const allowed = canUseProvider({
    providerClass: verdict.class,
    providerEnabled: row.enabled,
    caseAiExternalAllowed: caseRow.ai_external_allowed === true,
    caseConfidential: caseRow.ai_confidential !== false,
  });
  if (!allowed.allowed) throw new AiProviderForbiddenError(allowed.reason);

  const provider = await guardRow(pool, row, c.caseId);
  return { provider, context: frozen, local: false, defaultModel: row.default_model ?? null };
}
