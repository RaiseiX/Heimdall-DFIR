const express = require('express');
const { authenticate, requireRole } = require('../middleware/auth');
const { pool } = require('../config/database');
const logger = require('../config/logger').default;
const { ErreurModeleStore } = require('../services/reportTemplatesStore');
const { reserverEcriture } = require('../services/reportTemplatesLimite');
const { deposerLogo, lireLogos, purgerLogos, TAILLE_LOGO_MAX } = require('../services/reportTemplateAssets');
const { typeImage } = require('../services/reportIdentite');
const { ELEVATED } = require('../middleware/caseAccess');

const router = express.Router();

const RE_ID = /^\d{1,9}$/;
const RE_SHA = /^[0-9a-f]{64}$/;
const TYPES = ['image/png', 'image/jpeg'];

function repondreErreur(res, err) {
  if (err instanceof ErreurModeleStore) return res.status(err.status).json({ error: err.message, code: err.code });
  logger.error('[report-template-logos] error:', err && err.message);
  return res.status(500).json({ error: 'Erreur serveur' });
}

function limiteEcritures(req, res, next) {
  const r = reserverEcriture(req.user.id);
  if (r.ok) return next();
  res.set('Retry-After', String(r.retryAfter));
  return res.status(429).json({ error: 'Trop d\'ecritures de modeles, reessayer plus tard', code: 'limite_horaire' });
}

const lireCorps = express.raw({ type: TYPES, limit: TAILLE_LOGO_MAX });

function corpsBrut(req, res, next) {
  lireCorps(req, res, (err) => {
    if (err && err.type === 'entity.too.large') return res.status(413).json({ error: 'Logo de 2 Mo au plus', code: 'logo_trop_lourd' });
    if (err) return res.status(400).json({ error: 'Corps illisible', code: 'logo_illisible' });
    if (!Buffer.isBuffer(req.body)) return res.status(415).json({ error: 'PNG ou JPEG attendu', code: 'logo_type_refuse' });
    return next();
  });
}

router.post('/:id/logos', authenticate, requireRole('team_lead', 'admin'), (req, res, next) => {
  if (!RE_ID.test(req.params.id)) return res.status(404).json({ error: 'Template non trouvé', code: 'modele_introuvable' });
  return next();
}, limiteEcritures, corpsBrut, async (req, res) => {
  try {
    const logo = await deposerLogo(pool, Number(req.params.id), req.body, { userId: req.user.id, ip: req.ip });
    return res.status(logo.nouveau ? 201 : 200).json(logo);
  } catch (err) {
    return repondreErreur(res, err);
  }
});

router.delete('/:id/logos', authenticate, requireRole('admin'), async (req, res) => {
  if (!RE_ID.test(req.params.id)) return res.status(404).json({ error: 'Template non trouvé', code: 'modele_introuvable' });
  try {
    return res.status(200).json(await purgerLogos(pool, Number(req.params.id), { userId: req.user.id, ip: req.ip }));
  } catch (err) {
    return repondreErreur(res, err);
  }
});

router.get('/:id/logos/:sha', authenticate, async (req, res) => {
  const { id, sha } = req.params;
  if (!RE_ID.test(id) || !RE_SHA.test(sha)) return res.status(404).json({ error: 'Logo non trouvé', code: 'logo_introuvable' });
  try {
    const modele = (await pool.query('SELECT archive_le FROM report_templates WHERE id = $1', [Number(id)])).rows[0];
    if (!modele || (modele.archive_le && !ELEVATED.has(req.user.role))) {
      return res.status(404).json({ error: 'Logo non trouvé', code: 'logo_introuvable' });
    }
    const octets = (await lireLogos(pool, Number(id), [sha])).get(sha);
    const type = octets ? typeImage(octets) : null;
    if (!type) return res.status(404).json({ error: 'Logo non trouvé', code: 'logo_introuvable' });
    res.set({
      'Content-Type': type,
      'X-Content-Type-Options': 'nosniff',
      'Content-Disposition': 'inline',
      'Cache-Control': 'private, max-age=3600, immutable',
      'Content-Security-Policy': "default-src 'none'",
    });
    return res.status(200).send(octets);
  } catch (err) {
    return repondreErreur(res, err);
  }
});

module.exports = router;
