import { AiProviderForbiddenError } from './guard';
import { ProviderHttpError } from './httpTransport';

export interface PublicAiError {
  status: number;
  body: { error: string; code: string };
}

export const PUBLIC_AI_MESSAGES = Object.freeze({
  forbidden: 'Ce fournisseur IA n\'est pas autorise pour cette affaire',
  auth: 'Authentification refusee par le fournisseur',
  rateLimit: 'Limite du fournisseur atteinte',
  balance: 'Solde du fournisseur epuise',
  overloaded: 'Fournisseur surcharge',
  unreachable: 'Fournisseur injoignable',
  providerError: 'Erreur du fournisseur',
  unavailable: 'Service IA indisponible',
});

function providerMessage(status: number | undefined): string {
  if (typeof status !== 'number') return PUBLIC_AI_MESSAGES.unreachable;
  if (status === 401 || status === 403) return PUBLIC_AI_MESSAGES.auth;
  if (status === 429) return PUBLIC_AI_MESSAGES.rateLimit;
  if (status === 402) return PUBLIC_AI_MESSAGES.balance;
  if (status === 529 || status === 503) return PUBLIC_AI_MESSAGES.overloaded;
  return PUBLIC_AI_MESSAGES.providerError;
}

export function toPublicAiError(err: unknown): PublicAiError {
  if (err instanceof AiProviderForbiddenError) {
    return { status: 403, body: { error: PUBLIC_AI_MESSAGES.forbidden, code: 'AI_PROVIDER_FORBIDDEN' } };
  }
  if (err instanceof ProviderHttpError) {
    return { status: 502, body: { error: providerMessage(err.status), code: 'AI_PROVIDER_ERROR' } };
  }
  return { status: 502, body: { error: PUBLIC_AI_MESSAGES.unavailable, code: 'AI_UNAVAILABLE' } };
}
