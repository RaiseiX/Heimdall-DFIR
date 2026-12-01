import * as net from 'net';

export type OllamaUrlVerdict = { ok: true } | { ok: false; raison: string };

type Env = Record<string, string | undefined>;

const HOTES_LOCAUX = new Set(['localhost', 'host.docker.internal']);

function ipv4Prive(ip: string): boolean {
  const o = ip.split('.').map(Number);
  if (o.length !== 4 || o.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  if (o[0] === 127 || o[0] === 10) return true;
  if (o[0] === 172 && o[1] >= 16 && o[1] <= 31) return true;
  return o[0] === 192 && o[1] === 168;
}

function ipv4Mappee(ip: string): string | null {
  const m = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(ip);
  if (!m) return null;
  const hi = parseInt(m[1], 16);
  const lo = parseInt(m[2], 16);
  return `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;
}

export function hotePrive(hote: string): boolean {
  const h = hote.toLowerCase();
  const famille = net.isIP(h);
  if (famille === 4) return ipv4Prive(h);
  if (famille === 6) {
    if (h === '::1') return true;
    const mappee = ipv4Mappee(h);
    return mappee !== null && ipv4Prive(mappee);
  }
  if (HOTES_LOCAUX.has(h)) return true;
  return !h.includes('.');
}

export function verifierOllamaUrl(env: Env = process.env): OllamaUrlVerdict {
  const valeur = typeof env.OLLAMA_URL === 'string' ? env.OLLAMA_URL : '';
  if (valeur === '') return { ok: true };
  const brut = valeur.trim();
  if (!brut) return { ok: false, raison: 'OLLAMA_URL ne contient que des espaces' };

  let url: URL;
  try {
    url = new URL(brut);
  } catch {
    return { ok: false, raison: 'OLLAMA_URL n\'est pas une URL valide' };
  }

  if (url.protocol !== 'http:') {
    return {
      ok: false,
      raison: `OLLAMA_URL doit utiliser le schema http: (schema refuse : ${url.protocol})`,
    };
  }

  const hote = url.hostname.replace(/^\[/, '').replace(/\]$/, '');
  if (!hote) return { ok: false, raison: 'OLLAMA_URL ne contient aucun hote' };

  if (hotePrive(hote)) return { ok: true };
  if (env.AI_ALLOW_EXTERNAL_OLLAMA === 'true') return { ok: true };

  return {
    ok: false,
    raison: `OLLAMA_URL pointe vers l'hote "${hote}", hors du reseau prive : les donnees d'enquete ne doivent pas quitter l'infrastructure. Utiliser une adresse privee ou definir AI_ALLOW_EXTERNAL_OLLAMA=true pour l'autoriser explicitement`,
  };
}

export function assertOllamaUrlAllowed(env: Env = process.env): void {
  const verdict = verifierOllamaUrl(env);
  if (!verdict.ok) throw new Error(verdict.raison);
}
