import { provider as ollama } from './ollama';
import type { AiProvider } from './types';

const REQUIRED_METHODS = ['probe', 'selectModel', 'chat', 'streamChat', 'chatWithTools', 'invalidateCache'] as const;
const DEFAULT_ID = ollama.id;

const providers = new Map<string, AiProvider>([[ollama.id, ollama]]);
let activeId = DEFAULT_ID;

function assertValid(candidate: any): asserts candidate is AiProvider {
  if (!candidate || typeof candidate.id !== 'string' || candidate.id.trim() === '') {
    throw new Error('Fournisseur IA invalide : identifiant manquant');
  }
  if (candidate.kind !== 'internal' && candidate.kind !== 'external') {
    throw new Error(`Fournisseur IA "${candidate.id}" invalide : kind doit valoir internal ou external`);
  }
  for (const name of REQUIRED_METHODS) {
    if (typeof candidate[name] !== 'function') {
      throw new Error(`Fournisseur IA "${candidate.id}" invalide : méthode ${name} manquante`);
    }
  }
}

export function registerProvider(candidate: AiProvider): void {
  assertValid(candidate);
  if (providers.has(candidate.id)) {
    throw new Error(`Fournisseur IA "${candidate.id}" déjà enregistré`);
  }
  providers.set(candidate.id, candidate);
}

export function getProvider(id: string): AiProvider {
  const found = providers.get(id);
  if (!found) throw new Error(`Fournisseur IA inconnu : ${id}`);
  return found;
}

export function listProviders(): AiProvider[] {
  return Array.from(providers.values());
}

export function setActiveProvider(id: string): void {
  getProvider(id);
  activeId = id;
}

export function getActiveProvider(): AiProvider {
  return getProvider(activeId);
}
