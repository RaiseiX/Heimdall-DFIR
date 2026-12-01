import type { Pool } from 'pg';
import { classifyProviderUrl } from './aiProviders/urlClass';
import { encryptSecret, decryptSecret, SecretBoxError } from './secretBox';

type Db = Pick<Pool, 'query'>;
type Env = Record<string, string | undefined>;

export type AiProviderErrorCode = 'VALIDATION' | 'NOT_FOUND' | 'DUPLICATE_NAME' | 'SECRETS_KEY_MISSING';

export class AiProviderError extends Error {
  readonly code: AiProviderErrorCode;
  constructor(code: AiProviderErrorCode, message: string) {
    super(message);
    this.name = 'AiProviderError';
    this.code = code;
  }
}

export interface PublicProvider {
  id: string;
  kind: string;
  name: string;
  base_url: string;
  default_model: string | null;
  enabled: boolean;
  has_key: boolean;
  class: 'internal' | 'external';
  created_at: Date | string;
  updated_at: Date | string;
}

export interface ProviderInput {
  kind?: unknown;
  name?: unknown;
  base_url?: unknown;
  default_model?: unknown;
  enabled?: unknown;
  secret?: unknown;
  clear_secret?: unknown;
}

const KINDS = ['ollama', 'openai-compat', 'anthropic', 'gemini'];
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const NAME_MAX = 80;
const MODEL_MAX = 120;
const SECRET_MAX = 4096;

const COLUMNS = 'id, kind, name, base_url, default_model, enabled, secret_enc, created_at, updated_at';

function invalid(message: string): AiProviderError {
  return new AiProviderError('VALIDATION', message);
}

function toPublic(row: any): PublicProvider {
  const verdict = classifyProviderUrl(row.kind, row.base_url);
  return {
    id: row.id,
    kind: row.kind,
    name: row.name,
    base_url: row.base_url,
    default_model: row.default_model ?? null,
    enabled: row.enabled === true,
    has_key: typeof row.secret_enc === 'string' && row.secret_enc !== '',
    class: verdict.class === 'internal' ? 'internal' : 'external',
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

function checkName(v: unknown): string {
  if (typeof v !== 'string') throw invalid('Le nom est obligatoire');
  const name = v.trim();
  if (name.length < 1 || name.length > NAME_MAX) throw invalid(`Le nom doit contenir entre 1 et ${NAME_MAX} caracteres`);
  return name;
}

function checkModel(v: unknown): string | null {
  if (v === undefined || v === null) return null;
  if (typeof v !== 'string') throw invalid('Le modele par defaut doit etre une chaine');
  const m = v.trim();
  if (m.length > MODEL_MAX) throw invalid(`Le modele par defaut est limite a ${MODEL_MAX} caracteres`);
  return m === '' ? null : m;
}

function checkKindAndUrl(kind: unknown, baseUrl: unknown): { kind: string; base_url: string } {
  if (typeof kind !== 'string' || !KINDS.includes(kind)) throw invalid('Type de fournisseur invalide');
  const verdict = classifyProviderUrl(kind, baseUrl);
  if (!verdict.ok) throw invalid(verdict.raison);
  return { kind, base_url: (baseUrl as string).trim() };
}

function checkSecret(v: unknown): string {
  if (typeof v !== 'string' || v === '' || v.length > SECRET_MAX) throw invalid('Secret invalide');
  return v;
}

function seal(secret: string, env: Env): string {
  try {
    return encryptSecret(secret, env);
  } catch (err) {
    if (err instanceof SecretBoxError && (err.code === 'SECRETS_KEY_MISSING' || err.code === 'SECRETS_KEY_INVALID')) {
      throw new AiProviderError('SECRETS_KEY_MISSING', 'AI_SECRETS_KEY is not configured');
    }
    throw new AiProviderError('VALIDATION', 'Secret invalide');
  }
}

function mapDbError(err: any): never {
  if (err && err.code === '23505') throw new AiProviderError('DUPLICATE_NAME', 'Ce nom est deja utilise');
  throw err;
}

export async function listProviders(pool: Db): Promise<PublicProvider[]> {
  const r = await pool.query(`SELECT ${COLUMNS} FROM ai_providers ORDER BY name ASC`);
  return r.rows.map(toPublic);
}

export async function getProvider(pool: Db, id: string): Promise<PublicProvider | null> {
  if (typeof id !== 'string' || !UUID_RE.test(id)) return null;
  const r = await pool.query(`SELECT ${COLUMNS} FROM ai_providers WHERE id = $1`, [id]);
  return r.rows.length ? toPublic(r.rows[0]) : null;
}

export async function createProvider(
  pool: Db,
  input: ProviderInput,
  userId: string | null,
  env: Env = process.env,
): Promise<PublicProvider> {
  const body = input || {};
  const { kind, base_url } = checkKindAndUrl(body.kind, body.base_url);
  const name = checkName(body.name);
  const model = checkModel(body.default_model);
  if (body.enabled !== undefined && typeof body.enabled !== 'boolean') throw invalid('enabled doit etre un booleen');
  const enabled = body.enabled === true;
  const secretEnc = body.secret === undefined || body.secret === null ? null : seal(checkSecret(body.secret), env);
  try {
    const r = await pool.query(
      `INSERT INTO ai_providers (kind, name, base_url, default_model, enabled, secret_enc, created_by)
       VALUES ($1, $2, $3, $4, $5, $6, $7)
       RETURNING ${COLUMNS}`,
      [kind, name, base_url, model, enabled, secretEnc, userId],
    );
    return toPublic(r.rows[0]);
  } catch (err) {
    return mapDbError(err);
  }
}

export async function updateProvider(
  pool: Db,
  id: string,
  input: ProviderInput,
  env: Env = process.env,
): Promise<PublicProvider> {
  return (await updateProviderDetailed(pool, id, input, env)).after;
}

export async function updateProviderDetailed(
  pool: Db,
  id: string,
  input: ProviderInput,
  env: Env = process.env,
): Promise<{ before: PublicProvider; after: PublicProvider }> {
  const body = input || {};
  if (typeof id !== 'string' || !UUID_RE.test(id)) throw new AiProviderError('NOT_FOUND', 'Fournisseur introuvable');
  const cur = await pool.query(`SELECT ${COLUMNS} FROM ai_providers WHERE id = $1`, [id]);
  if (!cur.rows.length) throw new AiProviderError('NOT_FOUND', 'Fournisseur introuvable');
  const existing = cur.rows[0];

  const { kind, base_url } = checkKindAndUrl(
    body.kind === undefined ? existing.kind : body.kind,
    body.base_url === undefined ? existing.base_url : body.base_url,
  );
  const name = body.name === undefined ? existing.name : checkName(body.name);
  const model = body.default_model === undefined ? existing.default_model ?? null : checkModel(body.default_model);
  if (body.enabled !== undefined && typeof body.enabled !== 'boolean') throw invalid('enabled doit etre un booleen');
  if (body.clear_secret !== undefined && typeof body.clear_secret !== 'boolean') throw invalid('clear_secret doit etre un booleen');
  const enabled = body.enabled === undefined ? existing.enabled === true : body.enabled;

  let secretEnc: string | null = existing.secret_enc ?? null;
  if (body.secret !== undefined && body.secret !== null) secretEnc = seal(checkSecret(body.secret), env);
  else if (body.clear_secret === true) secretEnc = null;

  try {
    const r = await pool.query(
      `UPDATE ai_providers
          SET name = $2, kind = $3, base_url = $4, default_model = $5, enabled = $6, secret_enc = $7, updated_at = NOW()
        WHERE id = $1
        RETURNING ${COLUMNS}`,
      [id, name, kind, base_url, model, enabled, secretEnc],
    );
    if (!r.rows.length) throw new AiProviderError('NOT_FOUND', 'Fournisseur introuvable');
    return { before: toPublic(existing), after: toPublic(r.rows[0]) };
  } catch (err) {
    return mapDbError(err);
  }
}

export async function deleteProvider(pool: Db, id: string): Promise<boolean> {
  if (typeof id !== 'string' || !UUID_RE.test(id)) return false;
  const r = await pool.query('DELETE FROM ai_providers WHERE id = $1', [id]);
  return (r.rowCount ?? 0) > 0;
}

export async function getDecryptedSecret(pool: Db, id: string, env: Env = process.env): Promise<string | null> {
  if (typeof id !== 'string' || !UUID_RE.test(id)) return null;
  const r = await pool.query('SELECT secret_enc FROM ai_providers WHERE id = $1', [id]);
  if (!r.rows.length || !r.rows[0].secret_enc) return null;
  return decryptSecret(r.rows[0].secret_enc, env);
}
