import type { Pool } from 'pg';
import type { AiProvider } from './types';
import { AiProviderForbiddenError } from './guard';
import { guardProvider, guardRegisteredProvider } from './guarded';
import { buildProviderFromRecord } from './factory';
import { getActiveProvider } from './registry';
import { classifyProviderUrl } from './urlClass';
import { getProvider, getDecryptedSecret } from '../aiProviderConfig';

declare const guardedBrand: unique symbol;

export type GuardedProvider = AiProvider & { readonly [guardedBrand]: true };

type Db = Pick<Pool, 'query'>;

const SECRETLESS_KINDS = new Set(['ollama']);

export async function resolveProvider(pool: Db, providerId: string): Promise<GuardedProvider> {
  const row = await getProvider(pool, providerId);
  if (!row) throw new AiProviderForbiddenError('Fournisseur introuvable');
  if (row.enabled !== true) throw new AiProviderForbiddenError('Fournisseur desactive');
  const verdict = classifyProviderUrl(row.kind, row.base_url);
  if (!verdict.ok) throw new AiProviderForbiddenError('URL de fournisseur refusee');
  const secret = SECRETLESS_KINDS.has(row.kind) ? null : await getDecryptedSecret(pool, row.id);
  const connector = buildProviderFromRecord(
    { id: row.id, kind: row.kind, base_url: row.base_url, default_model: row.default_model },
    secret,
  );
  return guardProvider({
    provider: connector,
    record: { id: row.id, kind: row.kind, base_url: row.base_url, enabled: row.enabled },
    pool,
  }) as GuardedProvider;
}

export async function resolveActiveProvider(pool: Db): Promise<GuardedProvider> {
  return guardRegisteredProvider({ provider: getActiveProvider(), pool }) as GuardedProvider;
}
