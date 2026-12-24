const express = require('express');
const rateLimit = require('express-rate-limit');
const { pool } = require('../config/database');
const { authenticate, auditCritical } = require('../middleware/auth');
const { caseAccessParam } = require('../middleware/caseAccess');
const logger = require('../config/logger').default;
const { PseudonymError, readTable, readSummary, readSuggestions, dismissTerm, addPerson, addTerm, removeTerm } = require('../services/reportPseudonymStore');

const router = express.Router();
router.use(authenticate);
router.param('caseId', caseAccessParam);

const limiter = rateLimit({
  windowMs: 60 * 1000,
  max: 120,
  keyGenerator: (req) => String(req.user.id),
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: { error: 'Trop de demandes', code: 'rate_limited' },
});

const audit = (req) => (db, action, details) =>
  auditCritical(db, req.user.id, action, 'case', req.params.caseId, details, req.ip);
const actor = (req) => ({ userId: req.user.id, audit: audit(req) });

const handle = (work) => async (req, res) => {
  res.set('Cache-Control', 'no-store');
  try {
    await work(req, res);
  } catch (err) {
    if (err instanceof PseudonymError) return res.status(err.status).json({ error: err.message, code: err.code });
    if (err && err.code === 'delai') return res.status(503).json({ error: 'Lecture trop longue', code: 'timeout' });
    // Database messages can quote the rejected term, so only the code is logged.
    logger.error('[report-pseudonyms] error', { code: err && err.code });
    return res.status(500).json({ error: 'Erreur serveur' });
  }
  return undefined;
};

router.get('/:caseId/pseudonyms', limiter, handle(async (req, res) => {
  const { people, digest } = await readTable(pool, req.params.caseId);
  await audit(req)(pool, 'report_pseudonyms_read', { people: people.length, digest });
  res.json({ people, digest });
}));

router.get('/:caseId/pseudonyms/summary', limiter, handle(async (req, res) => {
  res.json(await readSummary(pool, req.params.caseId));
}));

router.get('/:caseId/pseudonyms/suggestions', limiter, handle(async (req, res) => {
  res.json(await readSuggestions(pool, req.params.caseId));
}));

router.post('/:caseId/pseudonyms/dismissals', limiter, handle(async (req, res) => {
  await dismissTerm(pool, req.params.caseId, req.body && req.body.term, actor(req));
  res.status(204).end();
}));

router.post('/:caseId/pseudonyms', limiter, handle(async (req, res) => {
  res.status(201).json(await addPerson(pool, req.params.caseId, req.body && req.body.terms, actor(req)));
}));

router.post('/:caseId/pseudonyms/:personId/terms', limiter, handle(async (req, res) => {
  res.status(201).json(await addTerm(pool, req.params.caseId, req.params.personId, req.body, actor(req)));
}));

router.delete('/:caseId/pseudonyms/:personId/terms/:termId', limiter, handle(async (req, res) => {
  await removeTerm(pool, req.params.caseId, req.params.personId, req.params.termId, actor(req));
  res.status(204).end();
}));

module.exports = router;
