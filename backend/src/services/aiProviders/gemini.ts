import { createTransport, ProviderHttpError, safeJson, unreachableProbe, probeFromNames, PROBE_TIMEOUT_MS, CACHE_TTL_MS } from './httpTransport';
import type { AiProvider, ChatConfig, StreamChatConfig, ToolsConfig, ToolsResult, ProbeResult, TaskTier, GuardedExtras, AiUsage } from './types';

export interface GeminiOptions {
  id: string;
  baseUrl: string;
  apiKey: string;
  defaultModel?: string | null;
}

const DEFAULT_BASE = 'https://generativelanguage.googleapis.com/v1beta';
const UNSUPPORTED_KEYS = new Set(['$schema', 'additionalProperties', '$defs', 'definitions']);
const MODEL_RE = /^[A-Za-z0-9._-]+$/;
const BLOCKED = 'réponse bloquée par le fournisseur';

function normalizeBase(baseUrl: string): URL {
  const url = new URL((baseUrl || '').trim() || DEFAULT_BASE);
  url.search = '';
  url.hash = '';
  return url;
}

function stripModelsPrefix(name: string): string {
  return name.startsWith('models/') ? name.slice('models/'.length) : name;
}

function safeModel(model: unknown): string {
  if (typeof model !== 'string') throw new ProviderHttpError('nom de modele invalide');
  const name = stripModelsPrefix(model.trim());
  if (!MODEL_RE.test(name) || /^\.+$/.test(name)) throw new ProviderHttpError('nom de modele invalide');
  return name;
}

function cleanSchema(node: any, namesOnly = false): any {
  if (Array.isArray(node)) return node.map((n) => cleanSchema(n));
  if (node && typeof node === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(node)) {
      if (!namesOnly && UNSUPPORTED_KEYS.has(k)) continue;
      out[k] = cleanSchema(v, !namesOnly && k === 'properties');
    }
    return out;
  }
  return node;
}

function convertMessages(messages: Array<{ role: string; content: string }>): { systemInstruction?: { parts: Array<{ text: string }> }; contents: Array<{ role: 'user' | 'model'; parts: Array<{ text: string }> }> } {
  const system: string[] = [];
  const contents: Array<{ role: 'user' | 'model'; parts: Array<{ text: string }> }> = [];
  for (const m of Array.isArray(messages) ? messages : []) {
    const text = typeof m.content === 'string' ? m.content : '';
    if (m.role === 'system') { system.push(text); continue; }
    contents.push({ role: m.role === 'assistant' ? 'model' : 'user', parts: [{ text }] });
  }
  return system.length > 0
    ? { systemInstruction: { parts: [{ text: system.join('\n\n') }] }, contents }
    : { contents };
}

function convertTools(tools: any[]): Array<{ functionDeclarations: Array<{ name: string; description: string; parameters?: unknown }> }> {
  const decls: Array<{ name: string; description: string; parameters?: unknown }> = [];
  for (const t of Array.isArray(tools) ? tools : []) {
    const f = t && t.function;
    if (!f || typeof f.name !== 'string' || f.name === '') continue;
    const d: { name: string; description: string; parameters?: unknown } = {
      name: f.name,
      description: typeof f.description === 'string' ? f.description : '',
    };
    if (f.parameters && typeof f.parameters === 'object') d.parameters = cleanSchema(f.parameters);
    decls.push(d);
  }
  return decls.length > 0 ? [{ functionDeclarations: decls }] : [];
}

function usageOf(data: any): AiUsage | null {
  const u = data && data.usageMetadata;
  if (!u || typeof u !== 'object') return null;
  const out: AiUsage = {};
  if (typeof u.promptTokenCount === 'number') out.promptTokens = u.promptTokenCount;
  if (typeof u.candidatesTokenCount === 'number') out.completionTokens = u.candidatesTokenCount;
  return out.promptTokens === undefined && out.completionTokens === undefined ? null : out;
}

function isBlocked(data: any): boolean {
  if (data && data.promptFeedback && data.promptFeedback.blockReason) return true;
  return !Array.isArray(data && data.candidates) || data.candidates.length === 0;
}

function partsOf(data: any): any[] {
  const c = data && Array.isArray(data.candidates) ? data.candidates[0] : null;
  const parts = c && c.content && c.content.parts;
  return Array.isArray(parts) ? parts : [];
}

export function createGeminiProvider(opts: GeminiOptions): AiProvider {
  const apiKey = opts && typeof opts.apiKey === 'string' ? opts.apiKey : '';
  if (apiKey === '') throw new Error('Cle de fournisseur requise');
  let base: URL;
  try { base = normalizeBase(opts.baseUrl); } catch { throw new Error('URL de fournisseur Gemini invalide'); }
  const defaultModel = typeof opts.defaultModel === 'string' && opts.defaultModel.trim() !== '' ? opts.defaultModel.trim() : null;

  function describeStatus(status: number): string {
    if (status === 400 || status === 403) return 'requête ou authentification refusée par le fournisseur';
    if (status === 429) return 'limite du fournisseur atteinte';
    if (status === 402) return 'solde du fournisseur épuisé';
    return `erreur HTTP ${status}`;
  }

  function extractDetail(raw: string): string {
    const j = safeJson(raw);
    const m = j && j.error && j.error.message;
    return typeof m === 'string' ? m : raw;
  }

  const transport = createTransport({
    base,
    headers: { 'x-goog-api-key': apiKey },
    secret: apiKey,
    describeStatus,
    extractDetail,
  });

  function reportUsage(config: GuardedExtras | undefined, u: AiUsage | null): void {
    if (u && config && typeof config.onUsage === 'function') {
      try { config.onUsage(u); } catch { }
    }
  }

  let cache: { status: ProbeResult; at: number } | null = null;

  async function probe(): Promise<ProbeResult> {
    if (cache && Date.now() - cache.at < CACHE_TTL_MS) return cache.status;
    let status: ProbeResult;
    try {
      const data = await transport.getJson('/models?pageSize=1000', PROBE_TIMEOUT_MS);
      const list: any[] = Array.isArray(data && data.models) ? data.models : [];
      const names = list
        .filter((m) => m && typeof m.name === 'string' && m.name !== '')
        .filter((m) => !Array.isArray(m.supportedGenerationMethods) || m.supportedGenerationMethods.includes('generateContent'))
        .map((m) => stripModelsPrefix(m.name as string));
      status = probeFromNames(names);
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

  function body(messages: any[], tools?: any[]): Record<string, unknown> {
    const b: Record<string, unknown> = { ...convertMessages(messages) };
    if (tools) {
      const t = convertTools(tools);
      if (t.length > 0) b.tools = t;
    }
    return b;
  }

  async function chat(config: ChatConfig & GuardedExtras): Promise<string> {
    const model = safeModel(config.model);
    const data = await transport.postJson(`/models/${model}:generateContent`, body(config.messages));
    reportUsage(config, usageOf(data));
    if (isBlocked(data)) throw new ProviderHttpError(BLOCKED);
    return partsOf(data).filter((p) => p && typeof p.text === 'string').map((p) => p.text).join('');
  }

  async function chatWithTools(config: ToolsConfig & GuardedExtras): Promise<ToolsResult> {
    const model = safeModel(config.model);
    const data = await transport.postJson(`/models/${model}:generateContent`, body(config.messages, config.tools));
    reportUsage(config, usageOf(data));
    if (isBlocked(data)) throw new ProviderHttpError(BLOCKED);
    const parts = partsOf(data);
    const content = parts.filter((p) => p && typeof p.text === 'string').map((p) => p.text).join('');
    const toolCalls = parts
      .filter((p) => p && p.functionCall && typeof p.functionCall.name === 'string' && p.functionCall.name !== '')
      .map((p) => ({ name: p.functionCall.name as string, args: p.functionCall.args && typeof p.functionCall.args === 'object' ? p.functionCall.args : {} }));
    return { content, toolCalls };
  }

  async function streamChat(config: StreamChatConfig & GuardedExtras): Promise<void> {
    const { onToken, onDone, onError } = config;
    let fullText = '';
    let usage: AiUsage | null = null;
    let sawCandidate = false;

    const handleLine = (line: string) => {
      const t = line.trim();
      if (!t.startsWith('data:')) return;
      const payload = t.slice(5).trim();
      if (payload === '') return;
      let j: any;
      try { j = JSON.parse(payload); } catch { return; }
      if (!j || typeof j !== 'object') return;
      if (j.promptFeedback && j.promptFeedback.blockReason) throw new ProviderHttpError(BLOCKED);
      const u = usageOf(j);
      if (u) usage = u;
      if (Array.isArray(j.candidates) && j.candidates.length > 0) sawCandidate = true;
      for (const p of partsOf(j)) {
        if (p && typeof p.text === 'string' && p.text !== '') {
          fullText += p.text;
          onToken(p.text);
        }
      }
    };

    try {
      const model = safeModel(config.model);
      await transport.postStream(`/models/${model}:streamGenerateContent?alt=sse`, body(config.messages), handleLine);
      if (!sawCandidate) throw new ProviderHttpError(BLOCKED);
    } catch (err) {
      const e = err instanceof ProviderHttpError ? err : new ProviderHttpError('requete invalide');
      onError(e);
      throw e;
    }
    reportUsage(config, usage);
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
