import { Router, Request, Response, NextFunction } from 'express';

const { pool } = require('../config/database');
const { authenticate, requireRole, auditCritical } = require('../middleware/auth');
const { caseAccessParam } = require('../middleware/caseAccess');
const logger = require('../config/logger').default;
const { getProvider, listProviders } = require('../services/aiProviderConfig');

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const router = Router({ mergeParams: true });
router.use(authenticate, requireRole('team_lead'));
router.use((req: Request, res: Response, next: NextFunction) => caseAccessParam(req, res, next, req.params.caseId));

interface Settings {
  ai_external_allowed: boolean;
  confidential: boolean;
  ai_provider_id: string | null;
}

function fromRow(row: any): Settings {
  return {
    ai_external_allowed: row.ai_external_allowed === true,
    confidential: row.ai_confidential !== false,
    ai_provider_id: row.ai_provider_id ?? null,
  };
}

const SETTINGS_COLUMNS = 'ai_external_allowed, ai_confidential, ai_provider_id';

function internalError(res: Response, err: any): Response {
  logger.error(`ai case settings: internal error (${err && err.code ? err.code : 'no code'})`);
  return res.status(500).json({ error: 'Erreur interne' });
}

class CaseNotFound extends Error {}
class ConfidentialConflict extends Error {}
class InvalidProvider extends Error {}
class ProviderConflict extends Error {}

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
      logger.error('ai case settings: rollback failed');
    }
    throw err;
  } finally {
    client.release();
  }
}

router.get('/', async (req: Request, res: Response) => {
  try {
    const r = await pool.query(`SELECT ${SETTINGS_COLUMNS} FROM cases WHERE id = $1`, [req.params.caseId]);
    if (!r.rows.length) return res.status(404).json({ error: 'Affaire introuvable' });
    const all = await listProviders(pool);
    const providers = all
      .filter((p: any) => p.enabled === true && p.kind !== 'ollama')
      .map((p: any) => ({ id: p.id, name: p.name, kind: p.kind, class: p.class === 'internal' ? 'internal' : 'external' }));
    return res.json({ ...fromRow(r.rows[0]), providers });
  } catch (err) {
    return internalError(res, err);
  }
});

router.put('/', async (req: Request, res: Response) => {
  try {
    const b = (req as any).body && typeof (req as any).body === 'object' ? (req as any).body : {};
    const hasExternal = b.ai_external_allowed !== undefined;
    const hasConfidential = b.confidential !== undefined;
    const hasProvider = b.ai_provider_id !== undefined;
    if (!hasExternal && !hasConfidential && !hasProvider) {
      return res.status(400).json({ error: 'ai_external_allowed, confidential ou ai_provider_id est requis' });
    }
    if ((hasExternal && typeof b.ai_external_allowed !== 'boolean') || (hasConfidential && typeof b.confidential !== 'boolean')) {
      return res.status(400).json({ error: 'Les valeurs doivent etre des booleens' });
    }
    if (hasProvider && b.ai_provider_id !== null && (typeof b.ai_provider_id !== 'string' || !UUID_RE.test(b.ai_provider_id))) {
      return res.status(400).json({ error: 'ai_provider_id doit etre un identifiant valide ou null' });
    }

    const outcome = await inTransaction(async (client) => {
      const cur = await client.query(`SELECT ${SETTINGS_COLUMNS} FROM cases WHERE id = $1 FOR UPDATE`, [req.params.caseId]);
      if (!cur.rows.length) throw new CaseNotFound();
      const before = fromRow(cur.rows[0]);

      const confidential = hasConfidential ? b.confidential : before.confidential;
      const requested = hasExternal ? b.ai_external_allowed : before.ai_external_allowed;
      if (confidential && hasExternal && b.ai_external_allowed === true) throw new ConfidentialConflict();
      const externalAllowed = confidential ? false : requested;
      const externalUsable = !confidential && externalAllowed;

      let providerId: string | null = before.ai_provider_id;
      if (hasProvider) {
        providerId = null;
        if (b.ai_provider_id !== null) {
          const row = await getProvider(client, b.ai_provider_id);
          if (!row || row.enabled !== true || row.kind === 'ollama') throw new InvalidProvider();
          if (row.class !== 'internal' && !externalUsable) throw new ProviderConflict();
          providerId = row.id;
        }
      } else if (providerId !== null && !externalUsable) {
        const row = await getProvider(client, providerId);
        if (!row || row.class !== 'internal') providerId = null;
      }
      const after: Settings = { ai_external_allowed: externalAllowed, confidential, ai_provider_id: providerId };

      const upd = await client.query(
        `UPDATE cases SET ai_external_allowed = $2, ai_confidential = $3, ai_provider_id = $4, updated_at = NOW()
          WHERE id = $1
          RETURNING ${SETTINGS_COLUMNS}`,
        [req.params.caseId, after.ai_external_allowed, after.confidential, after.ai_provider_id],
      );
      if (!upd.rows.length) throw new CaseNotFound();
      const saved = fromRow(upd.rows[0]);

      await auditCritical(client, (req as any).user?.id ?? null, 'ai_case_settings_changed', 'case', req.params.caseId, { before, after: saved }, req.ip);
      return saved;
    });
    return res.json(outcome);
  } catch (err) {
    if (err instanceof CaseNotFound) return res.status(404).json({ error: 'Affaire introuvable' });
    if (err instanceof ConfidentialConflict) {
      return res.status(409).json({ error: 'Affaire confidentielle : retirez d\'abord la confidentialite pour autoriser un fournisseur externe' });
    }
    if (err instanceof InvalidProvider) return res.status(400).json({ error: 'Fournisseur IA introuvable, desactive ou non utilisable' });
    if (err instanceof ProviderConflict) {
      return res.status(409).json({ error: 'Fournisseur externe refuse : l\'affaire doit etre non confidentielle et autoriser l\'IA externe' });
    }
    return internalError(res, err);
  }
});

export = router;
