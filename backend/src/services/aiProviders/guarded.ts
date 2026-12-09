import type { Pool } from 'pg';
import type { AiProvider, AiUsage, AiCallContext, GuardedChatConfig, GuardedStreamConfig, GuardedToolsConfig, ToolsResult } from './types';
import { AiProviderForbiddenError, auditExternalCall, auditExternalProbe, canUseProvider } from './guard';
import type { ProviderClass } from './guard';
import { classifyProviderUrl } from './urlClass';
import { hotePrive } from '../ollamaUrl';
import logger from '../../config/logger';

export interface GuardRecord {
  id: string;
  kind: string;
  base_url: string;
  enabled: boolean;
}

export interface GuardProviderInput {
  provider: AiProvider;
  record: GuardRecord;
  pool: Pick<Pool, 'query'>;
  caseId?: string;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function validContext(ctx: unknown): ctx is AiCallContext {
  const c = ctx as AiCallContext | undefined;
  return !!c && typeof c.caseId === 'string' && UUID_RE.test(c.caseId);
}

export interface GuardRegisteredInput {
  provider: AiProvider;
  pool: Pick<Pool, 'query'>;
  caseId?: string;
}

interface ResolvedRecord {
  id: string;
  class: ProviderClass;
  kind: string;
  enabled: boolean;
  localFallback: boolean;
  boundCaseId: string | null;
}

const RECHECK_SQL = 'SELECT c.ai_provider_id, c.ai_confidential, c.ai_external_allowed, p.enabled, p.kind, p.base_url FROM cases c LEFT JOIN ai_providers p ON p.id = c.ai_provider_id WHERE c.id = $1';

function ollamaClass(): ProviderClass {
  const raw = process.env.OLLAMA_URL;
  if (typeof raw !== 'string' || raw.trim() === '') return 'internal';
  try {
    const host = new URL(raw.trim()).hostname.replace(/^\[/, '').replace(/\]$/, '');
    return host && hotePrive(host) ? 'internal' : 'external';
  } catch {
    return 'external';
  }
}

function boundId(caseId: unknown): string | null {
  return typeof caseId === 'string' && UUID_RE.test(caseId) ? caseId : null;
}

export function guardProvider(input: GuardProviderInput): AiProvider {
  const { provider, record, pool } = input;
  const verdict = classifyProviderUrl(record && record.kind, record && record.base_url);
  const cls: ProviderClass = verdict.class === 'internal' ? 'internal' : 'external';
  return build(provider, pool, { id: record.id, class: cls, kind: record.kind, enabled: record.enabled === true, localFallback: false, boundCaseId: boundId(input.caseId) });
}

export function guardRegisteredProvider(input: GuardRegisteredInput): AiProvider {
  const { provider, pool } = input;
  const cls: ProviderClass = provider.kind !== 'internal' ? 'external' : provider.id === 'ollama' ? ollamaClass() : 'internal';
  return build(provider, pool, { id: provider.id, class: cls, kind: provider.kind, enabled: true, localFallback: cls === 'external', boundCaseId: boundId(input.caseId) });
}

async function recheck(pool: Pick<Pool, 'query'>, caseId: string, record: ResolvedRecord): Promise<void> {
  const res = await pool.query(RECHECK_SQL, [caseId]);
  const row = res && res.rows && res.rows[0];
  if (!row) throw new AiProviderForbiddenError('Affaire introuvable');
  if (record.localFallback) {
    if (row.ai_provider_id != null) throw new AiProviderForbiddenError('Fournisseur modifie');
    if (ollamaClass() !== record.class) throw new AiProviderForbiddenError('Classe de fournisseur modifiee');
  } else {
    if (row.ai_provider_id !== record.id) throw new AiProviderForbiddenError('Fournisseur modifie');
    if (row.enabled !== true) throw new AiProviderForbiddenError('Fournisseur desactive');
    const verdict = classifyProviderUrl(row.kind, row.base_url);
    if (!verdict.ok || verdict.class !== record.class) throw new AiProviderForbiddenError('Classe de fournisseur modifiee');
  }
  const allowed = canUseProvider({
    providerClass: record.class,
    providerEnabled: true,
    caseAiExternalAllowed: row.ai_external_allowed === true,
    caseConfidential: row.ai_confidential !== false,
  });
  if (!allowed.allowed) throw new AiProviderForbiddenError(allowed.reason);
}

function build(provider: AiProvider, pool: Pick<Pool, 'query'>, record: ResolvedRecord): AiProvider {
  async function gateProbe(): Promise<void> {
    if (record.class !== 'external') return;
    if (record.enabled !== true) throw new AiProviderForbiddenError('Fournisseur desactive');
    await auditExternalProbe({ userId: null, providerId: record.id, kind: record.kind });
  }

  async function run<C extends { model?: string; context?: AiCallContext; onUsage?: (u: AiUsage) => void }, R>(
    config: C,
    call: (cfg: C) => Promise<R>,
  ): Promise<R> {
    if (record.boundCaseId !== null) {
      const bound = config && config.context;
      if (!bound || bound.caseId !== record.boundCaseId) throw new AiProviderForbiddenError('Contexte d\'affaire different de l\'affaire liee');
    }

    if (record.class !== 'external') {
      const verdict = canUseProvider({ providerClass: record.class, providerEnabled: record.enabled });
      if (!verdict.allowed) throw new AiProviderForbiddenError(verdict.reason);
      return call(config);
    }

    const ctx = config && config.context;
    if (!validContext(ctx)) throw new AiProviderForbiddenError('Contexte d\'affaire requis pour un fournisseur externe');
    if (record.enabled !== true) throw new AiProviderForbiddenError('Fournisseur desactive');
    await recheck(pool, ctx.caseId, record);

    const base = {
      userId: typeof ctx.userId === 'string' ? ctx.userId : null,
      caseId: ctx.caseId,
      provider: record.id,
      model: typeof config.model === 'string' ? config.model : '',
      ip: ctx.ip ?? null,
    };
    await auditExternalCall({ ...base, phase: 'start' });

    let usage: AiUsage = {};
    const wrapped = {
      ...config,
      onUsage: (u: AiUsage) => {
        usage = u;
        if (typeof config.onUsage === 'function') config.onUsage(u);
      },
    } as C;

    try {
      return await call(wrapped);
    } finally {
      try {
        await auditExternalCall({
          ...base,
          promptTokens: usage.promptTokens,
          completionTokens: usage.completionTokens,
          phase: 'end',
        });
      } catch {
        logger.error('Audit de fin d\'appel externe indisponible', { provider: record.id, case_id: ctx.caseId });
      }
    }
  }

  return {
    id: provider.id,
    kind: provider.kind,
    probe: async () => {
      await gateProbe();
      return provider.probe();
    },
    selectModel: async (tier) => {
      await gateProbe();
      return provider.selectModel(tier);
    },
    invalidateCache: () => provider.invalidateCache(),
    chat: (config: GuardedChatConfig) => run(config, (c) => provider.chat(c)),
    streamChat: (config: GuardedStreamConfig) => run(config, (c) => provider.streamChat(c)),
    chatWithTools: (config: GuardedToolsConfig): Promise<ToolsResult> => run(config, (c) => provider.chatWithTools(c)),
  };
}
