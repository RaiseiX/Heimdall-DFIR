const express = require('express');
const rateLimit = require('express-rate-limit');
const { pool } = require('../config/database');
const { authenticate } = require('../middleware/auth');
const { caseAccessParam } = require('../middleware/caseAccess');
const logger = require('../config/logger').default;
const {
  lireParametres, rechercherMentions, lectureSeule, ErreurMentions,
} = require('../services/reportMentionsRecherche');
const { resoudreMentions, MENTIONS_RESOLUTION_MAX, DELAI_RESOLUTION } = require('../services/reportMentionsResolution');
const { mentionValide } = require('../services/reportMentionsModele');
const { declencherChemins } = require('../services/reportMentionsChemins');

const LIMITES = Object.freeze({ recherchesMax: 120, resolutionsMax: 30, simultanesMax: 8 });
const FENETRE_MS = 60 * 1000;

function limiteur(max, code) {
  return rateLimit({
    windowMs: FENETRE_MS,
    max,
    keyGenerator: (req) => String(req.user.id),
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    handler: (req, res) => {
      const reset = req.rateLimit && req.rateLimit.resetTime ? Math.ceil((req.rateLimit.resetTime.getTime() - Date.now()) / 1000) : 60;
      res.set('Retry-After', String(Math.max(1, reset)));
      res.status(429).json({ error: 'Trop de requêtes', code });
    },
  });
}

function repondreErreur(res, err, contexte) {
  if (err instanceof ErreurMentions) {
    if (err.status === 503) res.set('Retry-After', '2');
    return res.status(err.status).json({ error: err.status === 400 ? `Paramètre invalide : ${err.code}` : 'Service momentanément indisponible', code: err.code });
  }
  logger.error(`[report-mentions] ${contexte}`, { code: err && err.code, message: err && err.message });
  return res.status(500).json({ error: 'Erreur serveur' });
}

function creerRouteur(options = {}) {
  const recherchesMax = options.recherchesMax ?? LIMITES.recherchesMax;
  const resolutionsMax = options.resolutionsMax ?? LIMITES.resolutionsMax;
  const simultanesMax = options.simultanesMax ?? LIMITES.simultanesMax;
  const declencher = options.declencher ?? ((caseId) => declencherChemins(pool, caseId));
  const enCours = new Set();
  let actives = 0;

  const router = express.Router();
  router.use(authenticate);
  router.param('caseId', caseAccessParam);

  router.get('/:caseId/mentions/recherche', limiteur(recherchesMax, 'limite'), async (req, res) => {
    res.set('Cache-Control', 'no-store');
    let parametres;
    try {
      parametres = lireParametres(req.query);
    } catch (err) {
      return repondreErreur(res, err, 'recherche');
    }
    const utilisateur = String(req.user.id);
    if (enCours.has(utilisateur)) {
      res.set('Retry-After', '1');
      return res.status(429).json({ error: 'Une recherche est déjà en cours', code: 'en_cours' });
    }
    if (actives >= simultanesMax) {
      res.set('Retry-After', '1');
      return res.status(429).json({ error: 'Service occupé', code: 'occupe' });
    }
    enCours.add(utilisateur);
    actives += 1;
    try {
      const reponse = await rechercherMentions(pool, req.params.caseId, parametres, { declencher });
      return res.json(reponse);
    } catch (err) {
      return repondreErreur(res, err, 'recherche');
    } finally {
      enCours.delete(utilisateur);
      actives -= 1;
    }
  });

  router.post('/:caseId/mentions/resolution', limiteur(resolutionsMax, 'limite'), async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const corps = req.body;
    const liste = corps && typeof corps === 'object' ? corps.mentions : undefined;
    if (!Array.isArray(liste) || liste.length < 1 || liste.length > MENTIONS_RESOLUTION_MAX || !liste.every(mentionValide)) {
      return res.status(400).json({ error: 'Paramètre invalide : mentions', code: 'mentions' });
    }
    if (liste.some((m) => m.type === 'chemin')) {
      Promise.resolve().then(() => declencher(req.params.caseId)).catch(() => undefined);
    }
    try {
      const reponse = await lectureSeule(pool, DELAI_RESOLUTION, (client) => resoudreMentions(client, req.params.caseId, liste));
      return res.json(reponse);
    } catch (err) {
      return repondreErreur(res, err, 'resolution');
    }
  });

  return router;
}

module.exports = creerRouteur();
module.exports.creerRouteur = creerRouteur;
module.exports.LIMITES = LIMITES;
