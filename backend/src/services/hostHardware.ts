import * as nodeFs from 'fs';
import * as nodeOs from 'os';
import * as nodeHttp from 'http';

export interface HostHardware {
  memory_total_gb: number | null;
  memory_available_gb: number | null;
  cpu_cores: number | null;
  gpu: { detected: boolean | null; vendor: string | null; vram_gb: number | null; source: string | null };
  disk: { free_gb: number | null; source: string | null };
  ollama: { reachable: boolean; version: string | null; loaded_models: Array<{ name: string; size_gb: number | null }> };
  overrides_applied: string[];
  unavailable: string[];
}

export interface HostHardwareDeps {
  fs?: { readFile: (path: string, enc: 'utf8') => Promise<string> };
  os?: { totalmem: () => number; freemem: () => number; cpus: () => unknown[] };
  docker?: any;
  http?: { getJson: (url: string, timeoutMs: number) => Promise<any> };
  env?: Record<string, string | undefined>;
  now?: () => number;
}

const GIB = 1024 ** 3;
const CACHE_MS = 10_000;
const HTTP_TIMEOUT_MS = 2_000;
const DOCKER_TIMEOUT_MS = 3_000;
const OLLAMA_CONTAINER = 'ollama';
const MODELS_PATH = '/root/.ollama';
const MAX_BODY = 1024 * 1024;

let cache: { at: number; value: HostHardware } | null = null;

export function resetHostHardwareCache(): void {
  cache = null;
}

const round2 = (n: number) => Math.round(n * 100) / 100;
const gb = (bytes: unknown): number | null => (typeof bytes === 'number' && Number.isFinite(bytes) && bytes > 0 ? round2(bytes / GIB) : null);

function withTimeout<T>(p: Promise<T>, ms: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const t = setTimeout(() => reject(new Error('timeout')), ms);
    p.then((v) => { clearTimeout(t); resolve(v); }, (e) => { clearTimeout(t); reject(e); });
  });
}

function defaultHttp() {
  return {
    getJson: (url: string, timeoutMs: number) => new Promise<any>((resolve, reject) => {
      const req = nodeHttp.get(url, { timeout: timeoutMs }, (res) => {
        if (res.statusCode !== 200) { res.resume(); reject(new Error('status')); return; }
        let size = 0;
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => {
          size += c.length;
          if (size > MAX_BODY) { req.destroy(); reject(new Error('too large')); return; }
          chunks.push(c);
        });
        res.on('end', () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); } catch { reject(new Error('json')); } });
        res.on('error', reject);
      });
      req.on('timeout', () => req.destroy(new Error('timeout')));
      req.on('error', reject);
    }),
  };
}

function defaultDocker(): any {
  const Docker = require('dockerode');
  return new Docker({ socketPath: '/var/run/docker.sock' });
}

function positiveNumber(raw: string | undefined): number | null {
  if (typeof raw !== 'string' || !/^\s*\d+(\.\d+)?\s*$/.test(raw)) return null;
  const n = Number(raw);
  return Number.isFinite(n) && n > 0 ? n : null;
}

function demux(buf: Buffer): string {
  const out: Buffer[] = [];
  let i = 0;
  while (i + 8 <= buf.length && (buf[i] === 1 || buf[i] === 2) && buf[i + 1] === 0 && buf[i + 2] === 0 && buf[i + 3] === 0) {
    const len = buf.readUInt32BE(i + 4);
    if (buf[i] === 1) out.push(buf.subarray(i + 8, i + 8 + len));
    i += 8 + len;
  }
  if (i === 0) return buf.toString('utf8');
  return Buffer.concat(out).toString('utf8');
}

async function readStream(stream: any): Promise<Buffer> {
  return new Promise<Buffer>((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    stream.on('data', (c: Buffer) => {
      size += c.length;
      if (size > MAX_BODY) { reject(new Error('too large')); return; }
      chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
    });
    stream.on('end', () => resolve(Buffer.concat(chunks)));
    stream.on('error', reject);
  });
}

function parseMeminfo(text: string): { total: number | null; available: number | null } {
  const grab = (key: string) => {
    const m = new RegExp(`^${key}:\\s+(\\d+)\\s*kB`, 'm').exec(text);
    return m ? gb(Number(m[1]) * 1024) : null;
  };
  return { total: grab('MemTotal'), available: grab('MemAvailable') };
}

function parseDf(text: string): number | null {
  const lines = text.trim().split('\n');
  if (lines.length < 2) return null;
  const cols = lines[lines.length - 1].trim().split(/\s+/);
  if (cols.length < 4) return null;
  const kb = Number(cols[3]);
  return Number.isFinite(kb) && kb >= 0 && /^\d+$/.test(cols[3]) ? round2((kb * 1024) / GIB) : null;
}

async function collect(deps: HostHardwareDeps): Promise<HostHardware> {
  const env = deps.env ?? process.env;
  const fsApi = deps.fs ?? { readFile: (p: string, enc: 'utf8') => nodeFs.promises.readFile(p, enc) };
  const osApi = deps.os ?? nodeOs;
  const httpApi = deps.http ?? defaultHttp();
  const unavailable: string[] = [];
  const overrides: string[] = [];

  let docker: any = null;
  try { docker = deps.docker ?? defaultDocker(); } catch { docker = null; }

  const ollamaBase = typeof env.OLLAMA_URL === 'string' && env.OLLAMA_URL ? env.OLLAMA_URL : null;
  const ollamaGet = async (p: string) => {
    if (!ollamaBase) throw new Error('unset');
    return httpApi.getJson(new URL(p, ollamaBase).toString(), HTTP_TIMEOUT_MS);
  };

  const [meminfo, dockerInfo, df, version, ps] = await Promise.all([
    fsApi.readFile('/proc/meminfo', 'utf8').then(parseMeminfo).catch(() => null),
    docker ? withTimeout(Promise.resolve().then(() => docker.info()), DOCKER_TIMEOUT_MS).catch(() => null) : Promise.resolve(null),
    docker
      ? withTimeout((async () => {
        const exec = await docker.getContainer(OLLAMA_CONTAINER).exec({ Cmd: ['df', '-Pk', MODELS_PATH], AttachStdout: true, AttachStderr: true });
        const stream = await exec.start({ hijack: true, stdin: false });
        return parseDf(demux(await readStream(stream)));
      })(), DOCKER_TIMEOUT_MS).catch(() => null)
      : Promise.resolve(null),
    ollamaBase ? ollamaGet('/api/version').catch(() => null) : Promise.resolve(null),
    ollamaBase ? ollamaGet('/api/ps').catch(() => null) : Promise.resolve(null),
  ]);

  if (!dockerInfo) unavailable.push('docker');

  let memTotal: number | null = meminfo?.total ?? null;
  let memAvail: number | null = meminfo?.available ?? null;
  if (memTotal === null) { try { memTotal = gb(osApi.totalmem()); } catch { memTotal = null; } }
  if (memAvail === null) { try { memAvail = gb(osApi.freemem()); } catch { memAvail = null; } }
  if (memTotal === null) memTotal = gb(dockerInfo?.MemTotal);

  let cpu: number | null = null;
  try { const n = osApi.cpus().length; cpu = n > 0 ? n : null; } catch { cpu = null; }
  if (cpu === null && typeof dockerInfo?.NCPU === 'number' && dockerInfo.NCPU > 0) cpu = dockerInfo.NCPU;
  if (cpu === null) unavailable.push('cpu');

  const ramOverride = positiveNumber(env.AI_HOST_RAM_GB);
  if (ramOverride !== null) { memTotal = ramOverride; memAvail = ramOverride; overrides.push('AI_HOST_RAM_GB'); }
  if (memTotal === null || memAvail === null) unavailable.push('memory');

  let gpu: HostHardware['gpu'] = { detected: null, vendor: null, vram_gb: null, source: null };
  if (dockerInfo) {
    const hasNvidia = Boolean(dockerInfo.Runtimes && typeof dockerInfo.Runtimes === 'object' && 'nvidia' in dockerInfo.Runtimes);
    gpu = hasNvidia
      ? { detected: true, vendor: 'nvidia', vram_gb: null, source: 'docker_runtime' }
      : { detected: false, vendor: null, vram_gb: null, source: 'docker_info' };
  }
  const vramOverride = positiveNumber(env.AI_HOST_VRAM_GB);
  if (vramOverride !== null) {
    gpu = { detected: true, vendor: gpu.vendor, vram_gb: vramOverride, source: 'override' };
    overrides.push('AI_HOST_VRAM_GB');
  }

  let disk: HostHardware['disk'] = df !== null ? { free_gb: df, source: 'df' } : { free_gb: null, source: null };
  const diskOverride = positiveNumber(env.AI_HOST_DISK_FREE_GB);
  if (diskOverride !== null) { disk = { free_gb: diskOverride, source: 'override' }; overrides.push('AI_HOST_DISK_FREE_GB'); }
  else if (df === null) unavailable.push('disk');

  const ver = version && typeof version.version === 'string' && version.version.length <= 64 ? version.version : null;
  const loaded = ps && Array.isArray(ps.models)
    ? ps.models
      .filter((m: any) => m && typeof m.name === 'string')
      .map((m: any) => ({ name: String(m.name).slice(0, 128), size_gb: gb(m.size) }))
    : [];
  if (ver === null) unavailable.push('ollama_version');
  if (!ps || !Array.isArray(ps.models)) unavailable.push('ollama_ps');

  return {
    memory_total_gb: memTotal,
    memory_available_gb: memAvail,
    cpu_cores: cpu,
    gpu,
    disk,
    ollama: { reachable: ver !== null || Boolean(ps && Array.isArray(ps.models)), version: ver, loaded_models: loaded },
    overrides_applied: overrides,
    unavailable,
  };
}

export async function getHostHardware(deps: HostHardwareDeps = {}): Promise<HostHardware> {
  const now = (deps.now ?? Date.now)();
  if (cache && now - cache.at < CACHE_MS && now >= cache.at) return cache.value;
  const value = await collect(deps);
  cache = { at: now, value };
  return value;
}
