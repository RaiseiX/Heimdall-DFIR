const express = require('express');
const { authenticate, requireRole } = require('../middleware/auth');
const { pool } = require('../config/database');
const logger = require('../config/logger').default;
const store = require('../services/reportTemplatesStore');
const { reserverEcriture } = require('../services/reportTemplatesLimite');

const router = express.Router();

const RE_ID = /^\d{1,9}$/;

function limiteEcritures(req, res, next) {
  const r = reserverEcriture(req.user.id);
  if (r.ok) return next();
  res.set('Retry-After', String(r.retryAfter));
  return res.status(429).json({ error: 'Trop d\'ecritures de modeles, reessayer plus tard', code: 'limite_horaire' });
}

router.post('/:id/dupliquer', authenticate, requireRole('team_lead', 'admin'), (req, res, next) => {
  if (!RE_ID.test(req.params.id)) return res.status(404).json({ error: 'Template non trouvé', code: 'modele_introuvable' });
  return next();
}, limiteEcritures, async (req, res) => {
  const corps = req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {};
  try {
    const modele = await store.dupliquerModele(pool, Number(req.params.id), { nom: corps.name, userId: req.user.id, ip: req.ip });
    return res.status(201).json(modele);
  } catch (err) {
    if (err instanceof store.ErreurModeleStore) return res.status(err.status).json({ error: err.message, code: err.code });
    logger.error('[report-template-duplication] error:', err && err.message);
    return res.status(500).json({ error: 'Erreur serveur' });
  }
});

module.exports = router;
