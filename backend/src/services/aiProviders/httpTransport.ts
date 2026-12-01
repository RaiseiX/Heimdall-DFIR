import http from 'http';
import https from 'https';
import { StringDecoder } from 'string_decoder';
import type { ProbeResult } from './types';

export const MAX_RESPONSE_BYTES = 8 * 1024 * 1024;
export const MAX_ERROR_DETAIL = 300;
export const PROBE_TIMEOUT_MS = 8000;
export const CACHE_TTL_MS = 60_000;

export class ProviderHttpError extends Error {
  readonly status?: number;
  readonly detail?: string;
  constructor(message: string, status?: number, detail?: string) {
    super(message);
    this.name = 'ProviderHttpError';
    this.status = status;
    if (detail) this.detail = detail;
  }
}

function envMs(name: string, fallback: number): number {
  const n = parseInt(process.env[name] || '', 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

export function genTimeout(): number { return envMs('AI_GEN_TIMEOUT_MS', 180000); }
export function idleTimeout(): number { return envMs('AI_STREAM_IDLE_MS', 120000); }

export function safeJson(s: string): any { try { return JSON.parse(s); } catch { return {}; } }

export function maskSecret(text: string, secret: string | null): string {
  return secret ? text.split(secret).join('[masque]') : text;
}

export function unreachableProbe(): ProbeResult {
  return { reachable: false, models: [], tier: 'none', preferred: { fast: null, standard: null, deep: null } };
}

export function probeFromNames(names: string[]): ProbeResult {
  const models = names.map((name) => ({ name, parameterCount: null, sizeGB: null }));
  const first = models.length > 0 ? models[0].name : null;
  return {
    reachable: true,
    models,
    tier: first ? 'standard' : 'none',
    preferred: { fast: null, standard: first, deep: null },
  };
}

export interface TransportOptions {
  base: URL;
  headers: Record<string, string>;
  secret: string | null;
  describeStatus: (status: number) => string;
  extractDetail?: (raw: string) => string;
}

export interface Transport {
  postJson(path: string, payload: unknown): Promise<any>;
  getJson(path: string, timeoutMs: number): Promise<any>;
  postStream(path: string, payload: unknown, onLine: (line: string) => void): Promise<void>;
}

export function createTransport(opts: TransportOptions): Transport {
  const { base, secret } = opts;
  const lib = base.protocol === 'https:' ? https : http;

  function httpError(status: number, raw: string): ProviderHttpError {
    let text = raw;
    if (opts.extractDetail) {
      try { text = opts.extractDetail(raw); } catch { text = raw; }
    }
    const detail = maskSecret(text, secret).slice(0, MAX_ERROR_DETAIL);
    if (status >= 300 && status < 400) return new ProviderHttpError('redirection refusee par le connecteur', status, detail);
    return new ProviderHttpError(opts.describeStatus(status), status, detail);
  }

  function netError(err: any): ProviderHttpError {
    if (err instanceof ProviderHttpError) return err;
    return new ProviderHttpError('fournisseur injoignable');
  }

  function send(
    method: 'GET' | 'POST',
    path: string,
    body: string | undefined,
    timeoutMs: number,
    accept: string,
    onResponse: (res: http.IncomingMessage, finish: (err?: Error) => void) => void,
    idleMs?: number,
  ): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      let settled = false;
      let req: http.ClientRequest | null = null;
      const finish = (err?: Error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (err) {
          if (req) req.destroy();
          reject(netError(err));
        } else resolve();
      };
      const timer = setTimeout(() => finish(new ProviderHttpError('delai de generation depasse')), timeoutMs);
      const headers: Record<string, string | number> = { ...opts.headers, Accept: accept };
      if (body !== undefined) {
        headers['Content-Type'] = 'application/json';
        headers['Content-Length'] = Buffer.byteLength(body);
      }
      try {
        req = lib.request(
          {
            hostname: base.hostname.replace(/^\[/, '').replace(/\]$/, ''),
            port: base.port,
            path: base.pathname.replace(/\/+$/, '') + path,
            method,
            headers,
            agent: false,
          },
          (res) => onResponse(res, finish),
        );
      } catch {
        finish(new ProviderHttpError('requete invalide'));
        return;
      }
      req.on('error', (e) => finish(e));
      if (idleMs) req.setTimeout(idleMs, () => finish(new ProviderHttpError('flux interrompu : delai d\'inactivite depasse')));
      if (body !== undefined) req.write(body);
      req.end();
    });
  }

  async function requestJson(method: 'GET' | 'POST', path: string, body: string | undefined, timeoutMs: number): Promise<any> {
    let result: any;
    await send(method, path, body, timeoutMs, 'application/json', (res, finish) => {
      const status = res.statusCode || 0;
      const chunks: Buffer[] = [];
      let size = 0;
      res.on('data', (c: Buffer) => {
        size += c.length;
        if (status >= 200 && status < 300 && size > MAX_RESPONSE_BYTES) {
          finish(new ProviderHttpError('reponse du fournisseur trop volumineuse'));
          res.destroy();
          return;
        }
        if (size <= MAX_RESPONSE_BYTES) chunks.push(c);
      });
      res.on('error', (e) => finish(e));
      res.on('end', () => {
        const raw = Buffer.concat(chunks).toString('utf8');
        if (status < 200 || status >= 300) return finish(httpError(status, raw));
        try { result = JSON.parse(raw); } catch { return finish(new ProviderHttpError('reponse du fournisseur illisible')); }
        finish();
      });
    });
    return result;
  }

  return {
    postJson: (path, payload) => requestJson('POST', path, JSON.stringify(payload), genTimeout()),
    getJson: (path, timeoutMs) => requestJson('GET', path, undefined, timeoutMs),
    postStream: (path, payload, onLine) => send('POST', path, JSON.stringify(payload), genTimeout(), 'text/event-stream', (res, finish) => {
      const status = res.statusCode || 0;
      if (status < 200 || status >= 300) {
        const chunks: Buffer[] = [];
        let size = 0;
        res.on('data', (c: Buffer) => { size += c.length; if (size <= MAX_RESPONSE_BYTES) chunks.push(c); });
        res.on('error', (e) => finish(e));
        res.on('end', () => finish(httpError(status, Buffer.concat(chunks).toString('utf8'))));
        return;
      }
      let remainder = '';
      let total = 0;
      const decoder = new StringDecoder('utf8');
      const feed = (line: string): boolean => {
        try { onLine(line); return true; } catch (e) {
          finish(e instanceof ProviderHttpError ? e : new ProviderHttpError('erreur de traitement du flux'));
          res.destroy();
          return false;
        }
      };
      res.on('data', (chunk: Buffer) => {
        total += chunk.length;
        if (total > MAX_RESPONSE_BYTES) { finish(new ProviderHttpError('reponse du fournisseur trop volumineuse')); res.destroy(); return; }
        const lines = (remainder + decoder.write(chunk)).split('\n');
        remainder = lines.pop() ?? '';
        for (const l of lines) if (!feed(l)) return;
      });
      res.on('error', (e) => finish(e));
      res.on('end', () => {
        if (remainder && !feed(remainder)) return;
        finish();
      });
    }, idleTimeout()),
  };
}
