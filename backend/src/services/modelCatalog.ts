import * as fs from 'fs';
import * as path from 'path';

export type ModelKind = 'chat' | 'embedding';

export interface CatalogEntry {
  id: string;
  family: string;
  label: string;
  kind: ModelKind;
  params_b: number | null;
  active_params_b: number | null;
  disk_gb_min: number | null;
  disk_gb_max: number | null;
  context: number | null;
  capabilities: { tools: boolean | null; thinking: boolean | null; vision: boolean | null; embedding: boolean | null };
  languages: string | null;
  french: boolean | null;
  license: { name: string | null; url: string | null; verified: boolean };
  min_ollama_version: string | null;
  source_url: string;
  checked_on: string;
  notes: string;
  benchmark: null;
}

export type FitLevel = 'ok' | 'tight' | 'too_big' | 'unknown';
export type FitReason = 'memory' | 'disk' | 'ollama_version' | 'ollama_version_unknown' | 'size_unknown';

export interface FitResult {
  level: FitLevel;
  reasons: FitReason[];
  required_gb: number | null;
  usable_gb: number | null;
  disk_ok: boolean | null;
}

export interface FitHardware {
  memory_available_gb: number | null;
  gpu: { detected: boolean | null; vram_gb: number | null };
  disk: { free_gb: number | null };
  ollama: { loaded_models: Array<{ size_gb: number | null }> };
}

export const DEFAULT_CATALOG_PATH = path.join(__dirname, '..', 'data', 'modelCatalog.json');

const ENTRY_KEYS = [
  'id', 'family', 'label', 'kind', 'params_b', 'active_params_b', 'disk_gb_min', 'disk_gb_max', 'context',
  'capabilities', 'languages', 'french', 'license', 'min_ollama_version', 'source_url', 'checked_on', 'notes', 'benchmark',
];
const CAP_KEYS = ['embedding', 'thinking', 'tools', 'vision'];
const EPS = 1e-9;

function fail(msg: string): never {
  throw new Error(`Invalid model catalog: ${msg}`);
}

const isNum = (v: unknown) => typeof v === 'number' && Number.isFinite(v) && v > 0;
const numOrNull = (v: unknown) => v === null || isNum(v);
const boolOrNull = (v: unknown) => v === null || typeof v === 'boolean';
const isObj = (v: unknown): v is Record<string, any> => typeof v === 'object' && v !== null && !Array.isArray(v);

function validateEntry(e: unknown, index: number): CatalogEntry {
  if (!isObj(e)) fail(`entry ${index} is not an object`);
  for (const k of ENTRY_KEYS) if (!(k in e)) fail(`entry ${index} misses a field`);
  if (typeof e.id !== 'string' || !e.id || /latest/i.test(e.id)) fail(`entry ${index} has an invalid id`);
  const tag = `entry ${index}`;
  if (typeof e.family !== 'string' || !e.family) fail(`${tag} family`);
  if (typeof e.label !== 'string') fail(`${tag} label`);
  if (e.kind !== 'chat' && e.kind !== 'embedding') fail(`${tag} kind`);
  for (const k of ['params_b', 'active_params_b', 'disk_gb_min', 'disk_gb_max', 'context']) {
    if (!numOrNull(e[k])) fail(`${tag} ${k}`);
  }
  if (e.disk_gb_min !== null && e.disk_gb_max !== null && e.disk_gb_min > e.disk_gb_max) fail(`${tag} disk range`);
  if (!isObj(e.capabilities) || Object.keys(e.capabilities).sort().join() !== CAP_KEYS.join()) fail(`${tag} capabilities`);
  for (const v of Object.values(e.capabilities)) if (!boolOrNull(v)) fail(`${tag} capabilities`);
  if (e.languages !== null && typeof e.languages !== 'string') fail(`${tag} languages`);
  if (!boolOrNull(e.french)) fail(`${tag} french`);
  const l = e.license;
  if (!isObj(l) || typeof l.verified !== 'boolean') fail(`${tag} license`);
  if (l.name !== null && typeof l.name !== 'string') fail(`${tag} license`);
  if (l.url !== null && typeof l.url !== 'string') fail(`${tag} license`);
  if (l.verified && (typeof l.name !== 'string' || !l.name)) fail(`${tag} verified license without name`);
  if (e.min_ollama_version !== null && (typeof e.min_ollama_version !== 'string' || compareVersions(e.min_ollama_version, '0.0.0') === null)) {
    fail(`${tag} min_ollama_version`);
  }
  if (typeof e.source_url !== 'string' || !e.source_url.startsWith('https://')) fail(`${tag} source_url`);
  if (typeof e.checked_on !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(e.checked_on)) fail(`${tag} checked_on`);
  if (typeof e.notes !== 'string') fail(`${tag} notes`);
  if (e.benchmark !== null) fail(`${tag} benchmark`);
  return e as CatalogEntry;
}

export function loadCatalog(file: string = DEFAULT_CATALOG_PATH): CatalogEntry[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    fail('file unreadable or not valid JSON');
  }
  if (!Array.isArray(parsed)) fail('root is not an array');
  const seen = new Set<string>();
  return parsed.map((raw, i) => {
    const e = validateEntry(raw, i);
    if (seen.has(e.id)) fail(`duplicate id at entry ${i}`);
    seen.add(e.id);
    return e;
  });
}

export function compareVersions(a: unknown, b: unknown): number | null {
  const parse = (v: unknown): number[] | null => {
    if (typeof v !== 'string') return null;
    const m = /^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:[-+].*)?$/.exec(v.trim());
    if (!m) return null;
    return [Number(m[1]), Number(m[2] || 0), Number(m[3] || 0)];
  };
  const pa = parse(a);
  const pb = parse(b);
  if (!pa || !pb) return null;
  for (let i = 0; i < 3; i += 1) if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1;
  return 0;
}

const round2 = (n: number) => Math.round(n * 100) / 100;

export function evaluateFit(entry: Pick<CatalogEntry, 'disk_gb_min' | 'disk_gb_max' | 'min_ollama_version'>, hardware: FitHardware, ollamaVersion: string | null): FitResult {
  const reasons: FitReason[] = [];
  const size = entry.disk_gb_max ?? entry.disk_gb_min ?? null;

  let usable: number | null = null;
  const gpu = hardware?.gpu;
  if (gpu && gpu.detected === true && typeof gpu.vram_gb === 'number' && gpu.vram_gb > 0) {
    usable = gpu.vram_gb;
  } else if (typeof hardware?.memory_available_gb === 'number') {
    const loaded = (hardware.ollama?.loaded_models || []).reduce((s, m) => s + (typeof m.size_gb === 'number' ? m.size_gb : 0), 0);
    usable = hardware.memory_available_gb + loaded;
  }

  let required: number | null = null;
  let level: FitLevel = 'unknown';
  let diskOk: boolean | null = null;
  if (size === null) {
    reasons.push('size_unknown');
  } else {
    required = size * 1.15 + 0.8;
    if (usable !== null) {
      if (required <= 0.75 * usable + EPS) level = 'ok';
      else if (required <= usable + EPS) level = 'tight';
      else level = 'too_big';
    }
    const free = hardware?.disk?.free_gb;
    if (typeof free === 'number') diskOk = size * 1.1 + 2 <= free + EPS;
  }
  if (level === 'tight' || level === 'too_big') reasons.push('memory');
  if (diskOk === false) reasons.push('disk');
  if (entry.min_ollama_version) {
    const c = compareVersions(ollamaVersion, entry.min_ollama_version);
    if (c === null) reasons.push('ollama_version_unknown');
    else if (c < 0) reasons.push('ollama_version');
  }
  return {
    level,
    reasons,
    required_gb: required === null ? null : round2(required),
    usable_gb: usable === null ? null : round2(usable),
    disk_ok: diskOk,
  };
}

export function isInstalled(entry: { id: string }, installed: string[]): boolean {
  const hasTag = entry.id.includes(':');
  return installed.some((n) => n === entry.id || (!hasTag && n === `${entry.id}:latest`));
}

export type ModelNameKind = 'library' | 'namespace' | 'registry';
export interface ModelNameVerdict { ok: boolean; kind?: ModelNameKind; reason?: string }

const LIBRARY_RE = /^[a-z0-9][a-z0-9._-]*(:[A-Za-z0-9][A-Za-z0-9._-]*)?$/;
const NAMESPACE_RE = /^[a-z0-9][a-z0-9_-]*$/;
const PATH_SEGMENT_RE = /^[a-z0-9][a-z0-9._-]*$/;
const HOST_RE = /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:\d{1,5})?$/;
const MAX_NAME = 128;

export function parseModelName(name: unknown, opts: { allowCustomRegistry?: boolean } = {}): ModelNameVerdict {
  if (typeof name !== 'string' || name.length === 0) return { ok: false, reason: 'empty' };
  if (name.length > MAX_NAME) return { ok: false, reason: 'too_long' };
  if (/[\s\u0000-\u001f\u007f-\u009f]/.test(name)) return { ok: false, reason: 'forbidden_character' };
  if (name.includes('..') || name.includes('\\') || name.includes('@') || name.includes('://')) {
    return { ok: false, reason: 'forbidden_sequence' };
  }
  const parts = name.split('/');
  if (parts.some((p) => p.length === 0)) return { ok: false, reason: 'invalid_format' };
  if (parts.length === 1) {
    return LIBRARY_RE.test(name) ? { ok: true, kind: 'library' } : { ok: false, reason: 'invalid_format' };
  }
  const first = parts[0];
  const external = parts.length > 2 || first.includes('.') || first.includes(':') || first === 'localhost';
  if (!external) {
    return NAMESPACE_RE.test(first) && LIBRARY_RE.test(parts[1])
      ? { ok: true, kind: 'namespace' }
      : { ok: false, reason: 'invalid_format' };
  }
  if (!opts.allowCustomRegistry) return { ok: false, kind: 'registry', reason: 'registry_not_allowed' };
  const last = parts[parts.length - 1];
  const middle = parts.slice(1, -1);
  const valid = HOST_RE.test(first) && middle.every((p) => PATH_SEGMENT_RE.test(p)) && LIBRARY_RE.test(last);
  return valid ? { ok: true, kind: 'registry' } : { ok: false, kind: 'registry', reason: 'invalid_format' };
}

export function isCustomRegistryAllowed(env: Record<string, string | undefined> = process.env): boolean {
  return env.AI_ALLOW_CUSTOM_REGISTRY === 'true';
}
