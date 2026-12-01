import { Router, Request, Response, NextFunction } from 'express';

const { pool } = require('../config/database');
const { authenticate, requireRole, auditCritical } = require('../middleware/auth');
const { caseAccessParam } = require('../middleware/caseAccess');
const logger = require('../config/logger').default;

const router = Router({ mergeParams: true });
router.use(authenticate, requireRole('team_lead'));
router.use((req: Request, res: Response, next: NextFunction) => caseAccessParam(req, res, next, req.params.caseId));

interface Settings {
  ai_external_allowed: boolean;
  confidential: boolean;
}

function fromRow(row: any): Settings {
  return { ai_external_allowed: row.ai_external_allowed === true, confidential: row.ai_confidential !== false };
}

function internalError(res: Response, err: any): Response {
  logger.error(`ai case settings: internal error (${err && err.code ? err.code : 'no code'})`);
  return res.status(500).json({ error: 'Erreur interne' });
}

class CaseNotFound extends Error {}
class ConfidentialConflict extends Error {}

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
    const r = await pool.query('SELECT ai_external_allowed, ai_confidential FROM cases WHERE id = $1', [req.params.caseId]);
    if (!r.rows.length) return res.status(404).json({ error: 'Affaire introuvable' });
    return res.json(fromRow(r.rows[0]));
  } catch (err) {
    return internalError(res, err);
  }
});

router.put('/', async (req: Request, res: Response) => {
  try {
    const b = (req as any).body && typeof (req as any).body === 'object' ? (req as any).body : {};
    const hasExternal = b.ai_external_allowed !== undefined;
    const hasConfidential = b.confidential !== undefined;
    if (!hasExternal && !hasConfidential) {
      return res.status(400).json({ error: 'ai_external_allowed ou confidential est requis' });
    }
    if ((hasExternal && typeof b.ai_external_allowed !== 'boolean') || (hasConfidential && typeof b.confidential !== 'boolean')) {
      return res.status(400).json({ error: 'Les valeurs doivent etre des booleens' });
    }

    const outcome = await inTransaction(async (client) => {
      const cur = await client.query('SELECT ai_external_allowed, ai_confidential FROM cases WHERE id = $1 FOR UPDATE', [req.params.caseId]);
      if (!cur.rows.length) throw new CaseNotFound();
      const before = fromRow(cur.rows[0]);

      const confidential = hasConfidential ? b.confidential : before.confidential;
      const requested = hasExternal ? b.ai_external_allowed : before.ai_external_allowed;
      if (confidential && hasExternal && b.ai_external_allowed === true) throw new ConfidentialConflict();
      const after: Settings = { ai_external_allowed: confidential ? false : requested, confidential };

      const upd = await client.query(
        `UPDATE cases SET ai_external_allowed = $2, ai_confidential = $3, updated_at = NOW()
          WHERE id = $1
          RETURNING ai_external_allowed, ai_confidential`,
        [req.params.caseId, after.ai_external_allowed, after.confidential],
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
    return internalError(res, err);
  }
});

export = router;
