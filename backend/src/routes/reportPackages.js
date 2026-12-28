const express = require('express');
const { Readable } = require('stream');
const { pipeline } = require('stream/promises');
const { pool } = require('../config/database');
const { authenticate, requireRole, auditCritical } = require('../middleware/auth');
const { caseAccessParam } = require('../middleware/caseAccess');
const logger = require('../config/logger').default;
const { reserverVersionLourde } = require('../services/reportRateLimite');
const { isSigningKeyConfigured } = require('../services/reportSigning');
const { PackageError, createPackage, openPackage, listPackages, signingStatus } = require('../services/reportPackages');

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const handle = (work) => async (req, res) => {
  res.set('Cache-Control', 'no-store');
  try {
    await work(req, res);
  } catch (err) {
    if (res.headersSent) return res.destroy();
    if (err instanceof PackageError) return res.status(err.status).json({ error: err.message, code: err.code });
    logger.error('[report-packages] error', { code: err && err.code, message: err && err.message });
    return res.status(500).json({ error: 'Erreur serveur' });
  }
  return undefined;
};

const limited = (work) => async (req, res) => {
  const slot = await reserverVersionLourde(pool, req.user.id);
  if (!slot.ok) {
    res.set('Retry-After', String(slot.retryAfter));
    return res.status(429).json({ error: "Limite horaire d'exports atteinte", code: 'rate_limited' });
  }
  try {
    return await work(req, res);
  } finally {
    slot.liberer();
  }
};

const cases = express.Router();
cases.use(authenticate);
cases.param('caseId', caseAccessParam);
cases.param('reportId', (_req, res, next, value) => (UUID_RE.test(value) ? next() : res.status(400).json({ error: 'Identifiant invalide', code: 'invalid_id' })));

cases.get('/:caseId/packages', handle(async (req, res) => {
  res.json({ signing_configured: isSigningKeyConfigured(), packages: await listPackages(pool, req.params.caseId) });
}));

cases.post('/:caseId/packages/:reportId', handle(limited(async (req, res) => {
  const { caseId, reportId } = req.params;
  const { created, ...made } = await createPackage(pool, caseId, reportId, {
    userId: req.user.id,
    audit: (client, action, details) => auditCritical(client, req.user.id, action, 'report', reportId, details, req.ip),
  });
  res.status(created ? 201 : 200).json(made);
})));

cases.get('/:caseId/packages/:reportId', handle(limited(async (req, res) => {
  const { caseId, reportId } = req.params;
  const opened = await openPackage(pool, caseId, reportId);
  try {
    await auditCritical(pool, req.user.id, 'report_package_downloaded', 'report', reportId, {
      case_id: caseId, version_id: opened.versionId, zip_sha256: opened.zipSha256,
    }, req.ip);
    res.set({ 'Content-Type': 'application/zip', 'Content-Length': String(opened.size) });
    res.attachment(opened.filename);
    await pipeline(Readable.from(opened.bytes()), res);
  } finally {
    await opened.close();
  }
})));

const admin = express.Router();
admin.get('/', authenticate, requireRole('admin'), handle(async (_req, res) => {
  res.json(await signingStatus(pool));
}));

module.exports = { cases, admin };
