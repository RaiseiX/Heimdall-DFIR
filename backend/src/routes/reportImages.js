const express = require('express');
const rateLimit = require('express-rate-limit');
const { pool } = require('../config/database');
const { authenticate, auditLog } = require('../middleware/auth');
const { caseAccessParam } = require('../middleware/caseAccess');
const logger = require('../config/logger').default;
const { deposerImage, lireImage, ErreurImage, LIMITES_IMAGE } = require('../services/reportImages');

const LIMITES = Object.freeze({ envoisMax: 30 });
const FENETRE_MS = 60 * 1000;
const FENETRE_AUDIT_MS = 10 * 1000;
const TYPES = ['image/png', 'image/jpeg'];
const RE_SHA = /^[0-9a-f]{64}$/;
const ENTREES_AUDIT_MAX = 2000;

function creerRouteur(options = {}) {
  const envoisMax = options.debitMax ?? LIMITES.envoisMax;
  const quota = options.quota;
  const dernierRefus = new Map();

  async function refusAudite(req, raison, taille) {
    const cle = `${req.user.id}:${raison}`;
    const maintenant = Date.now();
    const precedent = dernierRefus.get(cle);
    if (precedent !== undefined && maintenant - precedent < FENETRE_AUDIT_MS) return;
    if (dernierRefus.size >= ENTREES_AUDIT_MAX) {
      for (const [k, t] of dernierRefus) if (maintenant - t >= FENETRE_AUDIT_MS) dernierRefus.delete(k);
      if (dernierRefus.size >= ENTREES_AUDIT_MAX) return;
    }
    dernierRefus.set(cle, maintenant);
    await auditLog(req.user.id, 'report_image_refused', 'case', req.params.caseId,
      { case_id: req.params.caseId, raison, taille }, req.ip);
  }

  const limiteur = rateLimit({
    windowMs: FENETRE_MS,
    max: envoisMax,
    keyGenerator: (req) => String(req.user.id),
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    handler: async (req, res) => {
      const reset = req.rateLimit && req.rateLimit.resetTime ? Math.ceil((req.rateLimit.resetTime.getTime() - Date.now()) / 1000) : 60;
      res.set('Retry-After', String(Math.max(1, reset)));
      await refusAudite(req, 'limite', 0);
      res.status(429).json({ error: 'Trop d\'envois d\'images', code: 'limite' });
    },
  });

  const lireCorps = express.raw({ type: TYPES, limit: LIMITES_IMAGE.tailleMax });

  function corpsBrut(req, res, next) {
    lireCorps(req, res, async (err) => {
      if (err && err.type === 'entity.too.large') {
        await refusAudite(req, 'image_trop_lourde', Number(req.headers['content-length']) || 0);
        return res.status(413).json({ error: 'Image de 5 Mio au plus', code: 'image_trop_lourde' });
      }
      if (err) return res.status(400).json({ error: 'Corps illisible', code: 'image_illisible' });
      if (!req.is(TYPES)) {
        await refusAudite(req, 'image_type_refuse', 0);
        return res.status(415).json({ error: 'PNG ou JPEG attendu', code: 'image_type_refuse' });
      }
      if (!Buffer.isBuffer(req.body) || req.body.length === 0) {
        return res.status(400).json({ error: 'Fichier vide', code: 'image_vide' });
      }
      return next();
    });
  }

  async function repondreErreur(req, res, err, taille) {
    if (err instanceof ErreurImage) {
      if (err.status === 503) res.set('Retry-After', '2');
      if (err.status === 429) res.set('Retry-After', '60');
      if (err.status === 500) logger.error('[report-images] erreur', { code: err.code });
      if (err.status !== 404 && err.status !== 503 && err.status !== 500) await refusAudite(req, err.code, taille);
      return res.status(err.status).json({ error: err.message, code: err.code });
    }
    logger.error('[report-images] erreur', { code: err && err.code, message: err && err.message });
    return res.status(500).json({ error: 'Erreur serveur' });
  }

  const router = express.Router();
  router.use(authenticate);
  router.param('caseId', caseAccessParam);

  router.post('/:caseId/images', limiteur, corpsBrut, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const origine = req.get('X-Image-Origine');
    try {
      const image = await deposerImage(pool, {
        caseId: req.params.caseId,
        octets: req.body,
        origine: origine === undefined ? null : origine,
        userId: req.user.id,
        ip: req.ip,
        quota,
      });
      return res.status(image.existait ? 200 : 201).json(image);
    } catch (err) {
      return await repondreErreur(req, res, err, req.body.length);
    }
  });

  router.get('/:caseId/images/:sha256', async (req, res) => {
    const { caseId, sha256 } = req.params;
    if (!RE_SHA.test(sha256)) return res.status(400).json({ error: 'Empreinte invalide', code: 'sha256_invalide' });
    try {
      const image = await lireImage(pool, caseId, sha256);
      if (!image) return res.status(404).json({ error: 'Image non trouvée', code: 'image_introuvable' });
      res.set({
        'Content-Type': image.mime,
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': "default-src 'none'; sandbox",
        'Cache-Control': 'private, no-cache',
        'Content-Disposition': 'inline',
        ETag: `"${image.sha256}"`,
      });
      return res.status(200).send(image.octets);
    } catch (err) {
      if (err instanceof ErreurImage && err.code === 'image_integrite') {
        logger.error('[report-images] integrite compromise', { case_id: caseId, sha256 });
        await auditLog(req.user.id, 'report_image_integrite', 'case', caseId, { case_id: caseId, sha256 }, req.ip);
        return res.status(500).json({ error: 'Integrité de l\'image compromise', code: 'image_integrite' });
      }
      return await repondreErreur(req, res, err, 0);
    }
  });

  return router;
}

module.exports = creerRouteur();
module.exports.creerRouteur = creerRouteur;
module.exports.LIMITES = LIMITES;
