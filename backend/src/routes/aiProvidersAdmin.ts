import { Router, Request, Response } from 'express';
import {
  listProviders, getProvider, createProvider, updateProviderDetailed, deleteProvider, AiProviderError,
} from '../services/aiProviderConfig';
import { isSecretsKeyConfigured } from '../services/secretBox';

const { pool } = require('../config/database');
const { authenticate, requireRole, auditCritical } = require('../middleware/auth');
const logger = require('../config/logger').default;

const router = Router();
router.use(authenticate, requireRole('admin'));

function origin(baseUrl: string): string | null {
  try {
    return new URL(baseUrl).origin;
  } catch {
    return null;
  }
}

function userId(req: Request): string | null {
  return (req as any).user?.id ?? null;
}

function fail(res: Response, err: any): Response {
  if (err instanceof AiProviderError) {
    if (err.code === 'VALIDATION') return res.status(400).json({ error: err.message });
    if (err.code === 'NOT_FOUND') return res.status(404).json({ error: err.message });
    if (err.code === 'DUPLICATE_NAME') return res.status(409).json({ error: err.message });
    if (err.code === 'SECRETS_KEY_MISSING') {
      return res.status(503).json({ error: 'La cle de chiffrement des secrets (AI_SECRETS_KEY) n\'est pas configuree', code: 'SECRETS_KEY_MISSING' });
    }
  }
  logger.error(`ai providers admin: ${err && err.auditFailure ? 'audit failure' : 'internal error'} (${err && err.code ? err.code : 'no code'})`);
  return res.status(500).json({ error: 'Erreur interne' });
}

async function inTransaction<T>(work: (client: any) => Promise<T>): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await work(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      logger.error('ai providers admin: rollback failed');
    }
    throw err;
  } finally {
    client.release();
  }
}

function body(req: Request): Record<string, unknown> {
  const b = (req as any).body;
  return b && typeof b === 'object' && !Array.isArray(b) ? b : {};
}

router.get('/config', (_req: Request, res: Response) => {
  res.json({ secrets_key_configured: isSecretsKeyConfigured(process.env) });
});

router.get('/providers', async (_req: Request, res: Response) => {
  try {
    res.json({ providers: await listProviders(pool) });
  } catch (err) {
    fail(res, err);
  }
});

router.post('/providers', async (req: Request, res: Response) => {
  try {
    const b = body(req);
    const provider = await inTransaction(async (client) => {
      const created = await createProvider(client, b, userId(req), process.env);
      await auditCritical(client, userId(req), 'ai_provider_created', 'ai_provider', created.id, {
        name: created.name,
        kind: created.kind,
        class: created.class,
        origin: origin(created.base_url),
        enabled: created.enabled,
        secret_changed: created.has_key,
      }, req.ip);
      return created;
    });
    res.status(201).json({ provider });
  } catch (err) {
    fail(res, err);
  }
});

router.put('/providers/:id', async (req: Request, res: Response) => {
  try {
    const b = body(req);
    const after = await inTransaction(async (client) => {
      const { before, after: updated } = await updateProviderDetailed(client, req.params.id, b, process.env);
      const secretChanged = (b.secret !== undefined && b.secret !== null) || b.clear_secret === true;
      const fields = ['name', 'kind', 'base_url', 'default_model', 'enabled']
        .filter((f) => (before as any)[f] !== (updated as any)[f]);
      await auditCritical(client, userId(req), 'ai_provider_updated', 'ai_provider', updated.id, {
        name: updated.name,
        changed_fields: fields,
        enabled: { before: before.enabled, after: updated.enabled },
        class: updated.class,
        origin: origin(updated.base_url),
        secret_changed: secretChanged,
      }, req.ip);
      return updated;
    });
    res.json({ provider: after });
  } catch (err) {
    fail(res, err);
  }
});

router.delete('/providers/:id', async (req: Request, res: Response) => {
  try {
    await inTransaction(async (client) => {
      const before = await getProvider(client, req.params.id);
      if (!before || !(await deleteProvider(client, before.id))) {
        throw new AiProviderError('NOT_FOUND', 'Fournisseur introuvable');
      }
      await auditCritical(client, userId(req), 'ai_provider_deleted', 'ai_provider', before.id, {
        name: before.name,
        kind: before.kind,
        class: before.class,
        origin: origin(before.base_url),
        enabled: before.enabled,
      }, req.ip);
    });
    res.json({ ok: true });
  } catch (err) {
    fail(res, err);
  }
});

export = router;
