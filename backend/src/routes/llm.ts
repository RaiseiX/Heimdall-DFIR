
import { Router, Request, Response } from 'express';
const { authenticate, requireRole } = require('../middleware/auth');
import * as llmService from '../services/llmService';
import * as aiRouter   from '../services/aiRouter';
import { getHostHardware } from '../services/hostHardware';
import {
  loadCatalog, evaluateFit, isInstalled, parseModelName, isCustomRegistryAllowed,
} from '../services/modelCatalog';
import type { CatalogEntry } from '../services/modelCatalog';
const { pool } = require('../config/database');
const { auditCritical } = require('../middleware/auth');
const logger = require('../config/logger').default;
import type { AuthRequest } from '../types/index';
import { toPublicAiError } from '../services/aiProviders/publicError';
import { AiProviderForbiddenError } from '../services/aiProviders/guard';
import { hotePrive } from '../services/ollamaUrl';

function ollamaHostIsPrivate(): boolean {
  try {
    const host = new URL(String(process.env.OLLAMA_URL || '').trim()).hostname.replace(/^\[/, '').replace(/\]$/, '');
    return host !== '' && hotePrive(host);
  } catch {
    return false;
  }
}

const router = Router();

// Full Ollama status: reachability, available models with sizes, and tier
// recommendation (fast / standard / deep). Used by the admin AI panel.
router.get('/status', authenticate, async (_req: Request, res: Response) => {
  try {
    const status = await aiRouter.probe();
    res.json(status);
  } catch {
    res.json({ reachable: false, models: [], tier: 'none',
               preferred: { fast: null, standard: null, deep: null } });
  }
});

router.get('/models', authenticate, async (_req: Request, res: Response) => {
  try {
    const status = await aiRouter.probe();
    // Shape is backward-compatible with the previous llmService.listModels() response
    res.json({ available: status.reachable, models: status.models.map((m) => m.name) });
  } catch {
    res.json({ available: false, models: [] });
  }
});

router.post('/analyze', authenticate, async (req: Request, res: Response) => {
  const { prompt, model = 'qwen2.5:7b', stream = true } = req.body;
  if (!prompt) return res.status(400).json({ error: 'prompt required' });
  if (!llmService.isAvailable()) {
    return res.status(503).json({ error: 'OLLAMA_URL not configured' });
  }
  if (!ollamaHostIsPrivate()) {
    const forbidden = toPublicAiError(new AiProviderForbiddenError('Hote Ollama hors reseau prive'));
    return res.status(forbidden.status).json(forbidden.body);
  }
  try {
    await llmService.streamAnalysis(prompt, model, res);
  } catch (err: unknown) {
    if (!res.headersSent) {
      const e = toPublicAiError(err);
      res.status(e.status).json(e.body);
    }
  }
});

let catalogCache: CatalogEntry[] | null = null;
function getCatalog(): CatalogEntry[] {
  if (!catalogCache) catalogCache = loadCatalog();
  return catalogCache;
}

let activePull: object | null = null;

function logFailure(scope: string, err: any) {
  logger.error(`llm ${scope}: ${err && err.auditFailure ? 'audit failure' : 'internal error'} (${err && err.code ? err.code : 'no code'})`);
}

function invalidName(res: Response) {
  return res.status(400).json({ error: 'Nom de modèle invalide', code: 'MODEL_NAME_INVALID' });
}

router.get('/hardware', authenticate, requireRole('admin'), async (_req: Request, res: Response) => {
  try {
    res.json(await getHostHardware());
  } catch (err) {
    logFailure('hardware', err);
    res.status(500).json({ error: 'Erreur interne' });
  }
});

router.get('/catalog', authenticate, requireRole('admin'), async (_req: Request, res: Response) => {
  try {
    const catalog = getCatalog();
    const [hardware, installed] = await Promise.all([getHostHardware(), llmService.listModels()]);
    const version = hardware.ollama.version;
    const models = catalog.map((entry) => {
      const fit = evaluateFit(entry, hardware, version);
      return {
        ...entry,
        installed: isInstalled(entry, installed),
        fit: { level: fit.level, reasons: fit.reasons, required_gb: fit.required_gb, disk_ok: fit.disk_ok },
      };
    });
    res.json({
      hardware: {
        memory_total_gb: hardware.memory_total_gb,
        memory_available_gb: hardware.memory_available_gb,
        cpu_cores: hardware.cpu_cores,
        gpu: hardware.gpu,
        disk: hardware.disk,
        ollama: { reachable: hardware.ollama.reachable, version },
        overrides_applied: hardware.overrides_applied,
      },
      models,
      custom_registry_allowed: isCustomRegistryAllowed(),
    });
  } catch (err) {
    logFailure('catalog', err);
    res.status(500).json({ error: 'Erreur interne' });
  }
});

router.post('/pull', authenticate, requireRole('admin'), async (req: Request, res: Response) => {
  const model = req.body?.model;
  const verdict = parseModelName(model, { allowCustomRegistry: isCustomRegistryAllowed() });
  if (!verdict.ok) return invalidName(res);
  if (!llmService.isAvailable()) {
    return res.status(503).json({ error: 'OLLAMA_URL not configured' });
  }
  if (activePull) {
    return res.status(409).json({ error: 'Un téléchargement est déjà en cours', code: 'PULL_IN_PROGRESS' });
  }

  const token = {};
  activePull = token;
  const release = () => { if (activePull === token) activePull = null; };
  res.on('close', release);

  try {
    const entry = getCatalog().find((e) => e.id === model);
    let oversizeConfirmed = false;
    if (entry) {
      const hardware = await getHostHardware();
      const fit = evaluateFit(entry, hardware, hardware.ollama.version);
      if (fit.disk_ok === false) {
        return res.status(409).json({ error: 'Espace disque insuffisant', code: 'DISK_INSUFFICIENT' });
      }
      if (fit.level === 'too_big') {
        if (req.body?.confirm_oversize !== true) {
          return res.status(409).json({
            error: 'Modèle trop volumineux pour la mémoire disponible',
            code: 'MODEL_TOO_BIG',
            required_gb: fit.required_gb,
            usable_gb: fit.usable_gb,
          });
        }
        oversizeConfirmed = true;
      }
    }

    await auditCritical(pool, (req as AuthRequest).user!.id, 'ai_model_pull_started', 'system', null,
      { model, catalog: Boolean(entry), oversize_confirmed: oversizeConfirmed }, req.ip);

    let ok = false;
    try {
      ok = (await llmService.pullModel(model, res)) === true;
    } catch (err) {
      logFailure('pull', err);
      if (!res.headersSent) res.status(502).json({ error: 'Téléchargement impossible' });
    }

    try {
      await auditCritical(pool, (req as AuthRequest).user!.id, 'ai_model_pull_finished', 'system', null, { model, ok }, req.ip);
    } catch (err) {
      logFailure('pull finish audit', err);
    }
  } catch (err) {
    logFailure('pull', err);
    if (!res.headersSent) res.status(500).json({ error: 'Erreur interne' });
  } finally {
    release();
  }
});

router.delete('/models/:model', authenticate, requireRole('admin'), async (req: Request, res: Response) => {
  const model = req.params.model;
  const verdict = parseModelName(model, { allowCustomRegistry: isCustomRegistryAllowed() });
  if (!verdict.ok) return invalidName(res);
  if (!llmService.isAvailable()) {
    return res.status(503).json({ error: 'OLLAMA_URL not configured' });
  }
  try {
    await auditCritical(pool, (req as AuthRequest).user!.id, 'ai_model_deleted', 'system', null, { model }, req.ip);
  } catch (err) {
    logFailure('delete', err);
    return res.status(500).json({ error: 'Erreur interne' });
  }
  try {
    await llmService.deleteModel(model);
    res.json({ ok: true });
  } catch (err: any) {
    if (err && err.statusCode === 404) return res.status(404).json({ error: 'Modèle introuvable' });
    res.status(502).json({ error: 'Suppression impossible' });
  }
});

export = router;
