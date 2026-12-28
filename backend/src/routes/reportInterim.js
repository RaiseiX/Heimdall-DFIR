const express = require('express');
const rateLimit = require('express-rate-limit');
const { pool } = require('../config/database');
const { authenticate } = require('../middleware/auth');
const { caseAccessParam } = require('../middleware/caseAccess');
const logger = require('../config/logger').default;
const reportDocs = require('../services/reportDocRegistry');
const { InterimError, planInterim, prepareChanges } = require('../services/reportInterim');

const router = express.Router();
router.use(authenticate);
router.param('caseId', caseAccessParam);

const limiter = (max) => rateLimit({
  windowMs: 60 * 1000,
  max,
  keyGenerator: (req) => String(req.user.id),
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: { error: 'Trop de demandes', code: 'rate_limited' },
});

const handle = (work) => async (req, res) => {
  res.set('Cache-Control', 'no-store');
  try {
    const { ydoc, modificationsExclues } = await reportDocs.geler(pool, req.params.caseId);
    return res.json(await work(req.params.caseId, ydoc, modificationsExclues === true));
  } catch (err) {
    if (err instanceof InterimError) return res.status(err.status).json({ error: err.message, code: err.code, ...(err.details ? { details: err.details } : {}) });
    logger.error('[report-interim] error', { code: err && err.code, message: err && err.message });
    return res.status(500).json({ error: 'Erreur serveur' });
  }
};

router.get('/:caseId/interim', limiter(30), handle(async (caseId, ydoc) => {
  const { number, last, section, line } = await planInterim(pool, caseId, ydoc);
  return { number, section, ...(line ? { line } : {}), last: last ? { number: last.number, created_at: last.created_at } : null };
}));

// Comparing two whole reports is heavy, hence the lower limit.
router.get('/:caseId/interim/changes', limiter(10), handle((caseId, ydoc, unsaved) => {
  // The last restriction may be among the changes that were not saved.
  if (unsaved) throw new InterimError(409, 'unsaved_changes', 'Des modifications récentes ne sont pas enregistrées');
  return prepareChanges(pool, caseId, ydoc);
}));

module.exports = router;
