const express = require('express');
const { authenticate, requireRole } = require('../middleware/auth');
const { pool } = require('../config/database');
const logger = require('../config/logger').default;
const store = require('../services/reportTemplatesStore');
const collab = require('../services/modeleCollab');
const { reserverEcriture } = require('../services/reportTemplatesLimite');

const router = express.Router();

const RE_ID = /^\d{1,9}$/;

function limiteEcritures(req, res, next) {
  const r = reserverEcriture(req.user.id);
  if (r.ok) return next();
  res.set('Retry-After', String(r.retryAfter));
  return res.status(429).json({ error: 'Trop d\'ecritures de modeles, reessayer plus tard', code: 'limite_horaire' });
}

function emettre(req, id, evenement, donnees) {
  const io = req.app && req.app.locals && req.app.locals.io;
  if (!io) return;
  try {
    io.to(`modele:${id}`).emit(evenement, donnees);
  } catch (err) {
    logger.warn('[report-template-collab] emit failed', { err: err && err.message });
  }
}

router.post('/:id/collaboration/enregistrer', authenticate, requireRole('team_lead', 'admin'), (req, res, next) => {
  if (!RE_ID.test(req.params.id)) return res.status(404).json({ error: 'Template non trouvé', code: 'modele_introuvable' });
  return next();
}, limiteEcritures, async (req, res) => {
  const id = Number(req.params.id);
  const corps = req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {};
  if (!Number.isInteger(corps.base_numero) || corps.base_numero < 1) {
    return res.status(400).json({ error: 'base_numero doit etre un entier positif', code: 'base_numero_invalide' });
  }
  const par = req.user.full_name || req.user.username || null;
  try {
    const r = await collab.enregistrer(pool, String(id), { baseNumero: corps.base_numero, userId: req.user.id, ip: req.ip });
    if (r.statut === 'creee') {
      emettre(req, id, 'modele:revision', { templateId: id, numero: r.numero, contenu: r.contenu, par, rebase: false });
      return res.status(201).json(r.modele);
    }
    if (r.statut === 'inchangee') return res.status(200).json(r.modele);
    if (r.statut === 'obsolete') return res.status(409).json({ error: 'Aucune session d\'edition active pour ce modele', code: 'obsolete' });
    if (r.statut === 'en_cours') return res.status(409).json({ error: 'Un enregistrement est deja en cours', code: 'enregistrement_en_cours' });
    if (r.rebase) {
      emettre(req, id, 'modele:update', { templateId: id, update: Buffer.from(r.rebase.update).toString('base64') });
      emettre(req, id, 'modele:revision', { templateId: id, numero: r.rebase.numero, contenu: r.rebase.contenu, par, rebase: true });
    }
    return res.status(409).json({
      error: 'Une autre revision a ete enregistree entre-temps',
      code: 'revision_depassee',
      details: { derniere: r.derniere },
    });
  } catch (err) {
    if (err instanceof store.ErreurModeleStore) {
      const sortie = { error: err.message, code: err.code };
      if (err.details) sortie.details = err.details;
      return res.status(err.status).json(sortie);
    }
    logger.error('[report-template-collab] error:', err && err.message);
    return res.status(500).json({ error: 'Erreur serveur' });
  }
});

module.exports = router;
