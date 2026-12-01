import { classifyProviderUrl } from './urlClass';
import { ProviderHttpError, CACHE_TTL_MS, PROBE_TIMEOUT_MS, createTransport, safeJson, unreachableProbe } from './httpTransport';
import type { AiProvider, ChatConfig, StreamChatConfig, ToolsConfig, ToolsResult, ProbeResult, TaskTier, GuardedExtras, AiUsage } from './types';

export interface OpenAiCompatOptions {
  id: string;
  baseUrl: string;
  apiKey?: string | null;
  defaultModel?: string | null;
}

export const OpenAiCompatError = ProviderHttpError;

function parseParamCount(name: string): number | null {
  const m = name.toLowerCase().match(/(\d+(?:\.\d+)?)b/);
  return m ? parseFloat(m[1]) : null;
}

function tierForParams(params: number | null): TaskTier {
  if (params === null) return 'standard';
  if (params >= 14) return 'deep';
  if (params >= 7) return 'standard';
  return 'fast';
}

function normalizeBase(baseUrl: string): URL {
  const url = new URL(baseUrl.trim());
  url.search = '';
  url.hash = '';
  const segments = url.pathname.split('/').filter((s) => s !== '');
  if (segments[segments.length - 1] !== 'v1') segments.push('v1');
  url.pathname = '/' + segments.join('/');
  return url;
}

function usageOf(data: any): AiUsage | null {
  const u = data && data.usage;
  if (!u || typeof u !== 'object') return null;
  const out: AiUsage = {};
  if (typeof u.prompt_tokens === 'number') out.promptTokens = u.prompt_tokens;
  if (typeof u.completion_tokens === 'number') out.completionTokens = u.completion_tokens;
  return out.promptTokens === undefined && out.completionTokens === undefined ? null : out;
}

export function createOpenAiCompatProvider(opts: OpenAiCompatOptions): AiProvider {
  const verdict = classifyProviderUrl('openai-compat', opts && opts.baseUrl);
  if (!verdict.ok) throw new Error('URL de fournisseur compatible OpenAI refusee');
  const kind = verdict.class;
  const base = normalizeBase(opts.baseUrl);
  const apiKey = typeof opts.apiKey === 'string' && opts.apiKey !== '' ? opts.apiKey : null;
  const defaultModel = typeof opts.defaultModel === 'string' && opts.defaultModel.trim() !== '' ? opts.defaultModel.trim() : null;
  const transport = createTransport({
    base,
    headers: apiKey ? { Authorization: `Bearer ${apiKey}` } : {},
    secret: apiKey,
    describeStatus,
  });

  function describeStatus(status: number): string {
    if (status === 401 || status === 403) return 'authentification refusee par le fournisseur';
    if (status === 429) return 'limite du fournisseur atteinte';
    return `erreur HTTP ${status}`;
  }

  const postJson = (suffix: string, payload: unknown): Promise<any> => transport.postJson(suffix, payload);

  function reportUsage(config: GuardedExtras | undefined, data: any): void {
    const u = usageOf(data);
    if (u && config && typeof config.onUsage === 'function') {
      try { config.onUsage(u); } catch { }
    }
  }

  let cache: { status: ProbeResult; at: number } | null = null;

  async function probe(): Promise<ProbeResult> {
    if (cache && Date.now() - cache.at < CACHE_TTL_MS) return cache.status;
    let status: ProbeResult;
    try {
      const data: any = await transport.getJson('/models', PROBE_TIMEOUT_MS);
      const list: any[] = Array.isArray(data && data.data) ? data.data : [];
      const models = list
        .filter((m) => m && typeof m.id === 'string' && m.id !== '')
        .map((m) => ({ name: m.id as string, parameterCount: parseParamCount(m.id), sizeGB: null }));
      const preferred: Record<TaskTier, string | null> = { fast: null, standard: null, deep: null };
      for (const t of ['fast', 'standard', 'deep'] as TaskTier[]) {
        const c = models
          .filter((m) => tierForParams(m.parameterCount) === t)
          .sort((a, b) => (b.parameterCount ?? 0) - (a.parameterCount ?? 0));
        preferred[t] = c[0] ? c[0].name : null;
      }
      const tier: TaskTier | 'none' = preferred.deep ? 'deep' : preferred.standard ? 'standard' : preferred.fast ? 'fast' : 'none';
      status = { reachable: true, models, tier, preferred };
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

  async function chat(config: ChatConfig & GuardedExtras): Promise<string> {
    const { model, messages, temperature = 0.1 } = config;
    const data = await postJson('/chat/completions', { model, messages, temperature, stream: false });
    reportUsage(config, data);
    const content = data && data.choices && data.choices[0] && data.choices[0].message && data.choices[0].message.content;
    return typeof content === 'string' ? content : '';
  }

  async function chatWithTools(config: ToolsConfig & GuardedExtras): Promise<ToolsResult> {
    const { model, messages, tools, temperature = 0 } = config;
    const data = await postJson('/chat/completions', { model, messages, temperature, stream: false, tools });
    reportUsage(config, data);
    const msg = (data && data.choices && data.choices[0] && data.choices[0].message) || {};
    const toolCalls = (Array.isArray(msg.tool_calls) ? msg.tool_calls : [])
      .map((tc: any) => ({
        name: tc && tc.function && tc.function.name,
        args: typeof (tc && tc.function && tc.function.arguments) === 'string'
          ? safeJson(tc.function.arguments)
          : ((tc && tc.function && tc.function.arguments) || {}),
      }))
      .filter((t: any) => t.name);
    return { content: typeof msg.content === 'string' ? msg.content : '', toolCalls };
  }

  async function streamChat(config: StreamChatConfig & GuardedExtras): Promise<void> {
    const { model, messages, temperature = 0.1, onToken, onReasoningToken, onDone, onError } = config;
    let fullText = '';
    let doneCalled = false;
    let usage: AiUsage | null = null;

    const callDone = () => {
      if (doneCalled) return;
      doneCalled = true;
      if (usage && typeof config.onUsage === 'function') {
        try { config.onUsage(usage); } catch { }
      }
      onDone(fullText);
    };

    const handleLine = (line: string) => {
      const t = line.trim();
      if (!t.startsWith('data:')) return;
      const payload = t.slice(5).trim();
      if (payload === '' ) return;
      if (payload === '[DONE]') { callDone(); return; }
      let j: any;
      try { j = JSON.parse(payload); } catch { return; }
      const u = usageOf(j);
      if (u) usage = u;
      const d = j && j.choices && j.choices[0] && j.choices[0].delta;
      if (!d) return;
      if (typeof d.reasoning_content === 'string' && d.reasoning_content !== '' && onReasoningToken) onReasoningToken(d.reasoning_content);
      if (typeof d.content === 'string' && d.content !== '') { fullText += d.content; onToken(d.content); }
    };

    try {
      await transport.postStream('/chat/completions', { model, messages, temperature, stream: true, stream_options: { include_usage: true } }, handleLine);
      callDone();
    } catch (err) {
      const e = err instanceof ProviderHttpError ? err : new ProviderHttpError('fournisseur injoignable');
      onError(e);
      throw e;
    }
  }

  return {
    id: opts.id,
    kind,
    probe,
    selectModel,
    chat,
    streamChat,
    chatWithTools,
    invalidateCache: () => { cache = null; },
  };
}
