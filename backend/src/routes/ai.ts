
import { Router, Response } from 'express';
import { Pool } from 'pg';
import type { AuthRequest } from '../types/index';
import * as aiService from '../services/aiService';
import * as llmService from '../services/llmService';
import { resolveForCase } from '../services/aiProviders/resolver';
import { toPublicAiError } from '../services/aiProviders/publicError';

const { authenticate, auditCritical } = require('../middleware/auth');
const logger = require('../config/logger').default;
const { caseAccessParam } = require('../middleware/caseAccess');
const MAX_MESSAGE_CHARS = 8000;
const router = Router();
router.use(authenticate);
router.param('caseId', caseAccessParam);

function pool(res: Response): Pool { return res.app.locals.pool; }

async function inTransaction<T>(db: Pool, work: (client: any) => Promise<T>): Promise<T> {
  const client = await db.connect();
  try {
    await client.query('BEGIN');
    const result = await work(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      logger.error('ai delete: rollback failed');
    }
    throw err;
  } finally {
    client.release();
  }
}

async function deleteWithAudit(req: AuthRequest, res: Response, table: string, action: string): Promise<void> {
  const caseId = req.params.caseId;
  try {
    await inTransaction(pool(res), async (client) => {
      const removed = await client.query(`DELETE FROM ${table} WHERE case_id = $1`, [caseId]);
      await auditCritical(client, req.user.id, action, 'case', caseId, { rows_deleted: removed.rowCount ?? 0 }, req.ip);
    });
    res.json({ ok: true });
  } catch (err: any) {
    logger.error(`ai delete ${action}: failed (${err && err.code ? err.code : 'no code'})`);
    res.status(500).json({ error: 'Erreur interne' });
  }
}
function io(res: Response)         { return res.app.locals.io; }

function sanitizeFreeText(text: string): string {
  return text.replace(/<[^>]*>/g, '').trim();
}

router.get('/ai/health', authenticate, (_req: AuthRequest, res: Response) => {
  res.json({ available: aiService.isAvailable() });
});

router.get('/ai/models', authenticate, async (_req: AuthRequest, res: Response) => {
  if (!aiService.isAvailable()) return res.json({ available: false, models: [] });
  try {
    const models = await llmService.listModels();
    res.json({ available: true, models });
  } catch {
    res.json({ available: false, models: [] });
  }
});

router.get('/cases/:caseId/ai/history', authenticate, async (req: AuthRequest, res: Response) => {
  const caseId = req.params.caseId;
  if (!caseId) return res.status(400).json({ error: 'caseId requis' });

  try {
    const history = await aiService.getConversationHistory(pool(res), caseId);
    res.json({ history });
  } catch (err: any) {
    logger.error(`ai history: failed (${err && err.code ? err.code : 'no code'})`);
    res.status(500).json({ error: 'Erreur interne' });
  }
});

router.post('/cases/:caseId/ai/chat', authenticate, async (req: AuthRequest, res: Response) => {
  const caseId = req.params.caseId;
  if (!caseId) return res.status(400).json({ error: 'caseId requis' });

  const { message, model, thinkingMode, agentType } = req.body;
  if (typeof message !== 'string' || !message.trim()) return res.status(400).json({ error: 'message requis' });
  if (message.length > MAX_MESSAGE_CHARS) return res.status(400).json({ error: 'Message trop long (max 8000 caractères)' });

  try {
    const binding = await resolveForCase(pool(res), { caseId, userId: req.user.id, ip: req.ip });
    if (binding.local && !aiService.isAvailable()) return res.status(503).json({ error: 'OLLAMA_URL non configuré' });
    const response = await aiService.chat(
      pool(res), binding, caseId, req.user.id, message.trim(), model, thinkingMode, agentType
    );
    res.json({ response });
  } catch (err: unknown) {
    const e = toPublicAiError(err);
    res.status(e.status).json(e.body);
  }
});

router.post('/cases/:caseId/ai/stream', authenticate, async (req: AuthRequest, res: Response) => {
  const caseId = req.params.caseId;
  if (!caseId) return res.status(400).json({ error: 'caseId requis' });

  const { message, model, thinkingMode, agentType } = req.body;
  if (typeof message !== 'string' || !message.trim()) return res.status(400).json({ error: 'message requis' });
  if (message.length > MAX_MESSAGE_CHARS) return res.status(400).json({ error: 'Message trop long (max 8000 caractères)' });

  try {
    const binding = await resolveForCase(pool(res), { caseId, userId: req.user.id, ip: req.ip });
    if (binding.local && !aiService.isAvailable()) return res.status(503).json({ error: 'OLLAMA_URL non configuré' });
    await aiService.chatStream(
      pool(res), binding, caseId, req.user.id, message.trim(), res, model, thinkingMode, agentType
    );
  } catch (err: unknown) {
    const e = toPublicAiError(err);
    if (!res.headersSent) {
      res.status(e.status).json(e.body);
    } else if (!res.writableEnded) {
      res.write(`data: ${JSON.stringify(e.body)}\n\n`);
      res.write('data: [DONE]\n\n');
      res.end();
    }
  }
});

// Analyst feedback — thumbs up (+1) / thumbs down (-1) on a specific AI response.
// Stored in ai_feedback for future RLHF-style prompt improvement analysis.
router.post('/cases/:caseId/ai/feedback', authenticate, async (req: AuthRequest, res: Response) => {
  const caseId = req.params.caseId;

  const { rating, agentType, model, msgRef } = req.body;
  if (rating !== 1 && rating !== -1) {
    return res.status(400).json({ error: 'rating doit être 1 (positif) ou -1 (négatif)' });
  }

  try {
    await pool(res).query(
      `INSERT INTO ai_feedback (case_id, user_id, rating, agent_type, model, msg_ref)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [caseId, req.user.id, rating, agentType ?? null, model ?? null, msgRef ?? null]
    );
    res.json({ ok: true });
  } catch (err: any) {
    logger.error(`ai feedback: failed (${err && err.code ? err.code : 'no code'})`);
    res.status(500).json({ error: 'Erreur interne' });
  }
});

router.delete('/cases/:caseId/ai/history', authenticate, async (req: AuthRequest, res: Response) => {
  const caseId = req.params.caseId;
  if (!caseId) return res.status(400).json({ error: 'caseId requis' });

  await deleteWithAudit(req, res, 'ai_conversations', 'ai_history_cleared');
});

router.get('/cases/:caseId/ai/context', authenticate, async (req: AuthRequest, res: Response) => {
  const caseId = req.params.caseId;
  if (!caseId) return res.status(400).json({ error: 'caseId requis' });

  try {
    const ctx = await aiService.getInvestigatorContext(pool(res), caseId);
    res.json({ freeText: ctx.freeText, updatedBy: ctx.updatedBy, updatedAt: ctx.updatedAt });
  } catch (err: any) {
    logger.error(`ai context read: failed (${err && err.code ? err.code : 'no code'})`);
    res.status(500).json({ error: 'Erreur interne' });
  }
});

router.put('/cases/:caseId/ai/context', authenticate, async (req: AuthRequest, res: Response) => {
  const caseId = req.params.caseId;
  if (!caseId) return res.status(400).json({ error: 'caseId requis' });

  const rawText: string = req.body.freeText ?? '';
  const freeText = sanitizeFreeText(rawText);

  if (freeText.length > 4000) {
    return res.status(400).json({ error: 'Contexte trop long (max 4000 caractères)' });
  }

  try {
    await aiService.saveInvestigatorContext(pool(res), caseId, req.user.id, freeText);

    io(res).to(`case:${caseId}`).emit('ai:context:updated', {
      caseId,
      updatedBy: req.user.username,
      preview:   freeText.slice(0, 100) + (freeText.length > 100 ? '...' : ''),
    });

    res.json({ ok: true });
  } catch (err: any) {
    logger.error(`ai context save: failed (${err && err.code ? err.code : 'no code'})`);
    res.status(500).json({ error: 'Erreur interne' });
  }
});

router.delete('/cases/:caseId/ai/context', authenticate, async (req: AuthRequest, res: Response) => {
  const caseId = req.params.caseId;
  if (!caseId) return res.status(400).json({ error: 'caseId requis' });

  await deleteWithAudit(req, res, 'ai_investigator_context', 'ai_context_cleared');
});

export = router;
