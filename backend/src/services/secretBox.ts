import * as crypto from 'crypto';

type Env = Record<string, string | undefined>;

export type SecretBoxCode = 'SECRETS_KEY_MISSING' | 'SECRETS_KEY_INVALID' | 'SECRET_INVALID' | 'SECRET_DECRYPT_FAILED';

export class SecretBoxError extends Error {
  readonly code: SecretBoxCode;
  constructor(code: SecretBoxCode, message: string) {
    super(message);
    this.name = 'SecretBoxError';
    this.code = code;
  }
}

const VERSION = 'v1';
const HEX_64 = /^[0-9a-fA-F]{64}$/;
const BASE64 = /^[A-Za-z0-9+/]*={0,2}$/;

function resolveKey(env: Env): Buffer {
  const raw = typeof env.AI_SECRETS_KEY === 'string' ? env.AI_SECRETS_KEY.trim() : '';
  if (!raw) throw new SecretBoxError('SECRETS_KEY_MISSING', 'AI_SECRETS_KEY is not configured');
  if (raw.toUpperCase().startsWith('CHANGEME')) {
    throw new SecretBoxError('SECRETS_KEY_INVALID', 'AI_SECRETS_KEY is still a placeholder');
  }
  if (!HEX_64.test(raw)) {
    throw new SecretBoxError('SECRETS_KEY_INVALID', 'AI_SECRETS_KEY must be 64 hexadecimal characters');
  }
  const jwt = typeof env.JWT_SECRET === 'string' ? env.JWT_SECRET.trim() : '';
  const audit = typeof env.AUDIT_HMAC_KEY === 'string' ? env.AUDIT_HMAC_KEY.trim() : '';
  if ((jwt && raw === jwt) || (audit && raw === audit)) {
    throw new SecretBoxError('SECRETS_KEY_INVALID', 'AI_SECRETS_KEY must differ from JWT_SECRET and AUDIT_HMAC_KEY');
  }
  return Buffer.from(raw, 'hex');
}

export function isSecretsKeyConfigured(env: Env = process.env): boolean {
  try {
    resolveKey(env);
    return true;
  } catch {
    return false;
  }
}

export function encryptSecret(plain: string, env: Env = process.env): string {
  const key = resolveKey(env);
  if (typeof plain !== 'string' || plain === '') {
    throw new SecretBoxError('SECRET_INVALID', 'Secret must be a non-empty string');
  }
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const enc = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${VERSION}:${iv.toString('base64')}:${tag.toString('base64')}:${enc.toString('base64')}`;
}

export function decryptSecret(stored: string, env: Env = process.env): string {
  const key = resolveKey(env);
  if (typeof stored !== 'string') throw new SecretBoxError('SECRET_INVALID', 'Stored secret has an invalid format');
  const parts = stored.split(':');
  if (parts.length !== 4 || parts[0] !== VERSION || !parts.slice(1).every((p) => BASE64.test(p))) {
    throw new SecretBoxError('SECRET_INVALID', 'Stored secret has an invalid format');
  }
  const iv = Buffer.from(parts[1], 'base64');
  const tag = Buffer.from(parts[2], 'base64');
  const data = Buffer.from(parts[3], 'base64');
  if (iv.length !== 12 || tag.length !== 16) {
    throw new SecretBoxError('SECRET_INVALID', 'Stored secret has an invalid format');
  }
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
  } catch {
    throw new SecretBoxError('SECRET_DECRYPT_FAILED', 'Stored secret could not be decrypted');
  }
}
