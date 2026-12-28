import * as crypto from 'crypto';

type Env = Record<string, string | undefined>;
export type SigningKeyCode = 'SIGNING_KEY_MISSING' | 'SIGNING_KEY_INVALID';

export class SigningKeyError extends Error {
  constructor(readonly code: SigningKeyCode, message: string) {
    super(message);
    this.name = 'SigningKeyError';
  }
}

export interface SigningKey {
  readonly privateKey: crypto.KeyObject;
  readonly publicKeyPem: string;
  readonly fingerprint: string;
}

const SEED_RE = /^[0-9a-f]{64}$/;
// PKCS#8 header of an Ed25519 private key (RFC 8410), followed by the 32-byte seed.
const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const OTHER_SECRETS = ['JWT_SECRET', 'AUDIT_HMAC_KEY', 'AI_SECRETS_KEY'];

export function publicKeyFingerprint(publicKeyPem: string): string {
  const der = crypto.createPublicKey(publicKeyPem).export({ type: 'spki', format: 'der' });
  return crypto.createHash('sha256').update(der).digest('hex');
}

export function loadSigningKey(env: Env = process.env): SigningKey {
  const seed = (env.REPORT_SIGNING_KEY ?? '').trim().toLowerCase();
  if (!seed) throw new SigningKeyError('SIGNING_KEY_MISSING', 'REPORT_SIGNING_KEY is not configured');
  if (!SEED_RE.test(seed)) throw new SigningKeyError('SIGNING_KEY_INVALID', 'REPORT_SIGNING_KEY must be 64 hexadecimal characters');
  if (OTHER_SECRETS.some((name) => (env[name] ?? '').trim().toLowerCase() === seed)) {
    throw new SigningKeyError('SIGNING_KEY_INVALID', 'REPORT_SIGNING_KEY must differ from the other secrets');
  }
  const privateKey = crypto.createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, Buffer.from(seed, 'hex')]), format: 'der', type: 'pkcs8',
  });
  const publicKeyPem = crypto.createPublicKey(privateKey).export({ type: 'spki', format: 'pem' }).toString();
  return { privateKey, publicKeyPem, fingerprint: publicKeyFingerprint(publicKeyPem) };
}

export function isSigningKeyConfigured(env: Env = process.env): boolean {
  try {
    loadSigningKey(env);
    return true;
  } catch {
    return false;
  }
}

export function signPayload(key: SigningKey, payload: Buffer): Buffer {
  return crypto.sign(null, payload, key.privateKey);
}
