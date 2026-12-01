import { hotePrive } from '../ollamaUrl';

export type ProviderUrlClass = 'internal' | 'external';

export type ProviderUrlVerdict =
  | { ok: true; class: ProviderUrlClass }
  | { ok: false; class?: ProviderUrlClass; raison: string };

const ALWAYS_EXTERNAL = new Set(['anthropic', 'gemini']);
const KINDS = new Set(['ollama', 'openai-compat', 'anthropic', 'gemini']);
const MAX_LENGTH = 2048;

export function classifyProviderUrl(kind: string, baseUrl: unknown): ProviderUrlVerdict {
  if (typeof kind !== 'string' || !KINDS.has(kind)) return { ok: false, raison: 'Type de fournisseur inconnu' };
  if (typeof baseUrl !== 'string') return { ok: false, raison: 'L\'URL doit etre une chaine' };
  const brut = baseUrl.trim();
  if (!brut) return { ok: false, raison: 'L\'URL est vide' };
  if (brut.length > MAX_LENGTH) return { ok: false, raison: 'L\'URL est trop longue' };

  let url: URL;
  try {
    url = new URL(brut);
  } catch {
    return { ok: false, raison: 'L\'URL n\'est pas analysable' };
  }

  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return { ok: false, raison: 'Seuls les schemas http: et https: sont acceptes' };
  }
  if (url.username || url.password) {
    return { ok: false, raison: 'L\'URL ne doit pas contenir d\'identifiants' };
  }
  const hote = url.hostname.replace(/^\[/, '').replace(/\]$/, '');
  if (!hote) return { ok: false, raison: 'L\'URL ne contient aucun hote' };

  const classe: ProviderUrlClass = !ALWAYS_EXTERNAL.has(kind) && hotePrive(hote) ? 'internal' : 'external';
  if (classe === 'external' && url.protocol !== 'https:') {
    return { ok: false, class: 'external', raison: 'Un fournisseur externe doit utiliser https:' };
  }
  return { ok: true, class: classe };
}
