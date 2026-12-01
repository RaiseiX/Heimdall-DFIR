import { createTransport, ProviderHttpError, safeJson, maskSecret, unreachableProbe, probeFromNames, PROBE_TIMEOUT_MS, CACHE_TTL_MS } from './httpTransport';
import type { AiProvider, ChatConfig, StreamChatConfig, ToolsConfig, ToolsResult, ProbeResult, TaskTier, GuardedExtras, AiUsage } from './types';

export interface AnthropicOptions {
  id: string;
  baseUrl: string;
  apiKey: string;
  defaultModel?: string | null;
}

const DEFAULT_BASE = 'https://api.anthropic.com';
const DEFAULT_VERSION = '2023-06-01';
const DEFAULT_MAX_TOKENS = 4096;

function maxTokens(): number {
  const raw = process.env.AI_EXTERNAL_MAX_TOKENS;
  if (typeof raw !== 'string' || !/^\d+$/.test(raw.trim())) return DEFAULT_MAX_TOKENS;
  const n = parseInt(raw.trim(), 10);
  return n >= 1 && n <= 200000 ? n : DEFAULT_MAX_TOKENS;
}

function apiVersion(): string {
  const v = (process.env.AI_ANTHROPIC_VERSION || '').trim();
  return /^[0-9A-Za-z._-]{1,40}$/.test(v) ? v : DEFAULT_VERSION;
}

function normalizeBase(baseUrl: string): URL {
  const url = new URL((baseUrl || '').trim() || DEFAULT_BASE);
  url.search = '';
  url.hash = '';
  const segments = url.pathname.split('/').filter((s) => s !== '');
  if (segments[segments.length - 1] === 'v1') segments.pop();
  url.pathname = '/' + segments.join('/');
  return url;
}

function convertMessages(messages: Array<{ role: string; content: string }>): { system?: string; messages: Array<{ role: 'user' | 'assistant'; content: string }> } {
  const system: string[] = [];
  const out: Array<{ role: 'user' | 'assistant'; content: string }> = [];
  for (const m of Array.isArray(messages) ? messages : []) {
    const content = typeof m.content === 'string' ? m.content : '';
    if (m.role === 'system') { system.push(content); continue; }
    const role = m.role === 'assistant' ? 'assistant' : 'user';
    const last = out[out.length - 1];
    if (last && last.role === role) last.content += '\n\n' + content;
    else out.push({ role, content });
  }
  return system.length > 0 ? { system: system.join('\n\n'), messages: out } : { messages: out };
}

function convertTools(tools: any[]): Array<{ name: string; description?: string; input_schema: unknown }> {
  const out: Array<{ name: string; description?: string; input_schema: unknown }> = [];
  for (const t of Array.isArray(tools) ? tools : []) {
    const f = t && t.function;
    if (!f || typeof f.name !== 'string' || f.name === '') continue;
    out.push({
      name: f.name,
      description: typeof f.description === 'string' ? f.description : '',
      input_schema: f.parameters && typeof f.parameters === 'object' ? f.parameters : { type: 'object', properties: {} },
    });
  }
  return out;
}

export function createAnthropicProvider(opts: AnthropicOptions): AiProvider {
  const apiKey = opts && typeof opts.apiKey === 'string' ? opts.apiKey : '';
  if (apiKey === '') throw new Error('Cle de fournisseur requise');
  let base: URL;
  try { base = normalizeBase(opts.baseUrl); } catch { throw new Error('URL de fournisseur Anthropic invalide'); }
  const defaultModel = typeof opts.defaultModel === 'string' && opts.defaultModel.trim() !== '' ? opts.defaultModel.trim() : null;

  function describeStatus(status: number): string {
    if (status === 401 || status === 403) return 'authentification refusée par le fournisseur';
    if (status === 429) return 'limite du fournisseur atteinte';
    if (status === 529) return 'fournisseur surchargé';
    return `erreur HTTP ${status}`;
  }

  function extractDetail(raw: string): string {
    const j = safeJson(raw);
    const m = j && j.error && j.error.message;
    return typeof m === 'string' ? m : raw;
  }

  function transport() {
    return createTransport({
      base,
      headers: { 'x-api-key': apiKey, 'anthropic-version': apiVersion() },
      secret: apiKey,
      describeStatus,
      extractDetail,
    });
  }

  function reportUsage(config: GuardedExtras | undefined, u: AiUsage | null): void {
    if (u && (u.promptTokens !== undefined || u.completionTokens !== undefined) && config && typeof config.onUsage === 'function') {
      try { config.onUsage(u); } catch { }
    }
  }

  function usageOf(usage: any): AiUsage {
    const out: AiUsage = {};
    if (usage && typeof usage.input_tokens === 'number') out.promptTokens = usage.input_tokens;
    if (usage && typeof usage.output_tokens === 'number') out.completionTokens = usage.output_tokens;
    return out;
  }

  function requestBody(model: string, messages: any[], extra: Record<string, unknown>): Record<string, unknown> {
    const conv = convertMessages(messages);
    const body: Record<string, unknown> = { model, max_tokens: maxTokens() };
    if (conv.system !== undefined) body.system = conv.system;
    body.messages = conv.messages;
    return { ...body, ...extra };
  }

  let cache: { status: ProbeResult; at: number } | null = null;

  async function probe(): Promise<ProbeResult> {
    if (cache && Date.now() - cache.at < CACHE_TTL_MS) return cache.status;
    let status: ProbeResult;
    try {
      const data = await transport().getJson('/v1/models?limit=1000', PROBE_TIMEOUT_MS);
      const list: any[] = Array.isArray(data && data.data) ? data.data : [];
      status = probeFromNames(list.filter((m) => m && typeof m.id === 'string' && m.id !== '').map((m) => m.id as string));
    } catch {
      status = unreachableProbe();
    }
    cache = { status, at: Date.now() };
    return status;
  }

  async function selectModel(_tier: TaskTier): Promise<string> {
    if (defaultModel) return defaultModel;
    const s = await probe();
    if (s.models.length > 0) return s.models[0].name;
    throw new Error('Aucun modele disponible chez le fournisseur');
  }

  function textOf(data: any): string {
    const blocks: any[] = Array.isArray(data && data.content) ? data.content : [];
    return blocks.filter((b) => b && b.type === 'text' && typeof b.text === 'string').map((b) => b.text).join('');
  }

  async function chat(config: ChatConfig & GuardedExtras): Promise<string> {
    const data = await transport().postJson('/v1/messages', requestBody(config.model, config.messages, { stream: false }));
    reportUsage(config, usageOf(data && data.usage));
    return textOf(data);
  }

  async function chatWithTools(config: ToolsConfig & GuardedExtras): Promise<ToolsResult> {
    const tools = convertTools(config.tools);
    const extra: Record<string, unknown> = { stream: false };
    if (tools.length > 0) extra.tools = tools;
    const data = await transport().postJson('/v1/messages', requestBody(config.model, config.messages, extra));
    reportUsage(config, usageOf(data && data.usage));
    const blocks: any[] = Array.isArray(data && data.content) ? data.content : [];
    const toolCalls = blocks
      .filter((b) => b && b.type === 'tool_use' && typeof b.name === 'string' && b.name !== '')
      .map((b) => ({ name: b.name as string, args: b.input && typeof b.input === 'object' ? b.input : {} }));
    return { content: textOf(data), toolCalls };
  }

  async function streamChat(config: StreamChatConfig & GuardedExtras): Promise<void> {
    const { model, messages, onToken, onDone, onError } = config;
    let fullText = '';
    let promptTokens: number | undefined;
    let completionTokens: number | undefined;
    const partial = new Map<number, string>();

    const handleLine = (line: string) => {
      const t = line.trim();
      if (!t.startsWith('data:')) return;
      const payload = t.slice(5).trim();
      if (payload === '') return;
      let j: any;
      try { j = JSON.parse(payload); } catch { return; }
      if (!j || typeof j !== 'object') return;
      switch (j.type) {
        case 'message_start': {
          const u = j.message && j.message.usage;
          if (u && typeof u.input_tokens === 'number') promptTokens = u.input_tokens;
          if (u && typeof u.output_tokens === 'number') completionTokens = u.output_tokens;
          break;
        }
        case 'content_block_delta': {
          const d = j.delta;
          if (!d) break;
          if (d.type === 'text_delta' && typeof d.text === 'string' && d.text !== '') {
            fullText += d.text;
            onToken(d.text);
          } else if (d.type === 'input_json_delta' && typeof d.partial_json === 'string' && typeof j.index === 'number') {
            partial.set(j.index, (partial.get(j.index) || '') + d.partial_json);
          }
          break;
        }
        case 'content_block_stop':
          if (typeof j.index === 'number') {
            const raw = partial.get(j.index);
            if (raw !== undefined) { safeJson(raw); partial.delete(j.index); }
          }
          break;
        case 'message_delta':
          if (j.usage && typeof j.usage.output_tokens === 'number') completionTokens = j.usage.output_tokens;
          break;
        case 'error': {
          const m = j.error && typeof j.error.message === 'string' ? j.error.message : '';
          throw new ProviderHttpError('erreur du fournisseur pendant le flux', undefined, maskSecret(m, apiKey).slice(0, 300));
        }
        default:
          break;
      }
    };

    try {
      await transport().postStream('/v1/messages', requestBody(model, messages, { stream: true }), handleLine);
    } catch (err) {
      const e = err instanceof ProviderHttpError ? err : new ProviderHttpError('fournisseur injoignable');
      onError(e);
      throw e;
    }
    reportUsage(config, { promptTokens, completionTokens });
    onDone(fullText);
  }

  return {
    id: opts.id,
    kind: 'external',
    probe,
    selectModel,
    chat,
    streamChat,
    chatWithTools,
    invalidateCache: () => { cache = null; },
  };
}
