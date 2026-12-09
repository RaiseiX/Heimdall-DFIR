const CLES_PAR_CODE = {
  AI_PROVIDER_FORBIDDEN: 'ai.errors.providerForbidden',
  AI_PROVIDER_ERROR: 'ai.errors.providerError',
  AI_UNAVAILABLE: 'ai.errors.unavailable',
};

const CLE_PAR_DEFAUT = 'ai.errors.providerError';

export function cleErreurIa(code) {
  return typeof code === 'string' && Object.hasOwn(CLES_PAR_CODE, code) ? CLES_PAR_CODE[code] : null;
}

export async function cleErreurReponseIa(res) {
  try {
    const corps = await res.json();
    return cleErreurIa(corps?.code);
  } catch {
    return null;
  }
}

export function cleErreurEvenementIa(evenement) {
  if (!evenement || typeof evenement !== 'object' || !evenement.error) return null;
  return cleErreurIa(evenement.code) || CLE_PAR_DEFAUT;
}

export async function arreterLecture(reader) {
  try {
    await reader.cancel();
  } catch {}
}
