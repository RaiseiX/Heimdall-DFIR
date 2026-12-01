import { provider as ollama } from './ollama';
import { createOpenAiCompatProvider } from './openaiCompat';
import { createAnthropicProvider } from './anthropic';
import { createGeminiProvider } from './gemini';
import { classifyProviderUrl } from './urlClass';
import type { AiProvider } from './types';

export interface ProviderRecord {
  id: string;
  kind: string;
  base_url: string;
  default_model?: string | null;
}

const DEFAULT_BASES: Record<string, string> = {
  anthropic: 'https://api.anthropic.com',
  gemini: 'https://generativelanguage.googleapis.com/v1beta',
};

export function buildProviderFromRecord(record: ProviderRecord, secret?: string | null): AiProvider {
  switch (record && record.kind) {
    case 'ollama':
      return ollama;
    case 'openai-compat':
      return createOpenAiCompatProvider({
        id: record.id,
        baseUrl: record.base_url,
        apiKey: secret ?? undefined,
        defaultModel: record.default_model ?? undefined,
      });
    case 'anthropic':
    case 'gemini': {
      if (typeof secret !== 'string' || secret === '') throw new Error('Cle de fournisseur requise');
      const baseUrl = (typeof record.base_url === 'string' ? record.base_url.trim() : '') || DEFAULT_BASES[record.kind];
      const verdict = classifyProviderUrl(record.kind, baseUrl);
      if (!verdict.ok) throw new Error('URL de fournisseur refusee');
      const make = record.kind === 'anthropic' ? createAnthropicProvider : createGeminiProvider;
      return make({ id: record.id, baseUrl, apiKey: secret, defaultModel: record.default_model ?? undefined });
    }
    default:
      throw new Error('Type de fournisseur inconnu');
  }
}
