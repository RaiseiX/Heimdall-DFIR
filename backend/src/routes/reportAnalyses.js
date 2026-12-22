const express = require('express');
const rateLimit = require('express-rate-limit');
const { pool } = require('../config/database');
const { authenticate, auditLog } = require('../middleware/auth');
const { caseAccessParam } = require('../middleware/caseAccess');
const logger = require('../config/logger').default;
const { estTypeAnalyse, uuidValide } = require('../services/reportAnalysesModele');
const { releverEtStocker, lireInstantane } = require('../services/reportAnalyses');
const { identiteActeur } = require('../services/reportBlocsModele');

const LIMITES = Object.freeze({ releveMax: 30, lectureMax: 120 });
const FENETRE_MS = 60 * 1000;
const INTROUVABLE = Object.freeze({ error: 'Élément introuvable', code: 'analyse_introuvable' });
const MESSAGES = Object.freeze({
  entree_invalide: 'Paramètre invalide : entree_invalide',
  releve_trop_volumineux: 'Relevé trop volumineux',
  releves_max: 'Nombre maximal de relevés atteint pour ce dossier',
  matrices_max: 'Nombre maximal de matrices de risque atteint',
  releve_en_cours: 'Un relevé est déjà en cours',
  delai: 'Délai dépassé',
});

function limiteur(max) {
  return rateLimit({
    windowMs: FENETRE_MS,
    max,
    keyGenerator: (req) => String(req.user.id),
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    handler: (req, res) => {
      const reset = req.rateLimit && req.rateLimit.resetTime ? Math.ceil((req.rateLimit.resetTime.getTime() - Date.now()) / 1000) : 60;
      res.set('Retry-After', String(Math.max(1, reset)));
      res.status(429).json({ error: 'Trop de requêtes', code: 'limite' });
    },
  });
}

const objet = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

function lireDemandeReleve(corps) {
  if (!objet(corps) || !estTypeAnalyse(corps.type)) return null;
  for (const cle of Object.keys(corps)) if (cle !== 'type' && cle !== 'entree') return null;
  return { type: corps.type, entree: corps.entree };
}

function repondreErreur(res, err, contexte) {
  const status = err && Number.isInteger(err.status) ? err.status : 0;
  const code = err && typeof err.code === 'string' ? err.code : '';
  if ((status === 400 || status === 409 || status === 413 || status === 429 || status === 503) && Object.prototype.hasOwnProperty.call(MESSAGES, code)) {
    if (status === 429) res.set('Retry-After', '2');
    return res.status(status).json({ error: MESSAGES[code], code });
  }
  logger.error(`[report-analyses] ${contexte}`, { code, message: err && err.message });
  return res.status(500).json({ error: 'Erreur serveur' });
}

function creerRouteur(options = {}) {
  const releveMax = options.releveMax ?? LIMITES.releveMax;
  const lectureMax = options.lectureMax ?? LIMITES.lectureMax;
  const delaiMs = options.delaiMs;
  const router = express.Router();
  router.use(authenticate);
  router.param('caseId', caseAccessParam);

  router.post('/:caseId/analyses/releve', limiteur(releveMax), async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const demande = lireDemandeReleve(req.body);
    if (!demande) return res.status(400).json({ error: MESSAGES.entree_invalide, code: 'entree_invalide' });
    try {
      const releve = await releverEtStocker(pool, req.params.caseId, req.user.id, demande.type, demande.entree, { auteur: identiteActeur(req.user) }, { delaiMs });
      try {
        await auditLog(req.user.id, 'report_analyse_releve', 'case', req.params.caseId, {
          case_id: req.params.caseId, type: demande.type, instantane: releve.instantane, empreinte: releve.empreinte,
        }, req.ip);
      } catch (errAudit) {
        logger.warn('[report-analyses] audit', { message: errAudit && errAudit.message });
      }
      return res.json({ instantane: releve.instantane, empreinte: releve.empreinte, releveLe: releve.releveLe, contenu: releve.contenu });
    } catch (err) {
      return repondreErreur(res, err, 'releve');
    }
  });

  router.get('/:caseId/analyses/:id', limiteur(lectureMax), async (req, res) => {
    res.set('Cache-Control', 'no-store');
    if (!uuidValide(req.params.id)) return res.status(404).json(INTROUVABLE);
    try {
      const lu = await lireInstantane(pool, req.params.caseId, req.params.id);
      if (!lu) return res.status(404).json(INTROUVABLE);
      return res.json(lu);
    } catch (err) {
      return repondreErreur(res, err, 'lecture');
    }
  });

  return router;
}

module.exports = creerRouteur();
module.exports.creerRouteur = creerRouteur;
module.exports.LIMITES = LIMITES;
