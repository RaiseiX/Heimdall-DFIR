const express = require('express');
const rateLimit = require('express-rate-limit');
const { pool } = require('../config/database');
const { authenticate, auditCritical } = require('../middleware/auth');
const { caseAccessParam } = require('../middleware/caseAccess');
const logger = require('../config/logger').default;
const reportDocs = require('../services/reportDocRegistry');
const service = require('../services/reportCommentaires');
const mentions = require('../services/reportCommentairesMentions');

const LIMITES = Object.freeze({ lecturesMax: 120, ecrituresMax: 30 });
const FENETRE_MS = 60 * 1000;
const FILTRES = Object.freeze({ 0: 'ouverts', 1: 'resolus' });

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

const MESSAGES = Object.freeze({
  ancre_invalide: 'Ancre invalide',
  corps_invalide: 'Commentaire invalide',
  reponse_a_reponse: 'On ne répond pas à une réponse',
  reponse_non_resolvable: 'Une réponse ne se résout pas',
  modification_vide: 'Aucune modification demandée',
  resolu_invalide: 'Paramètre invalide : resolu',
  non_auteur: 'Réservé à l’auteur du commentaire',
  non_autorise: 'Action non autorisée',
  introuvable: 'Élément introuvable',
  trop_de_fils: 'Trop de fils pour ce dossier',
  plafond_auteur: 'Limite de commentaires atteinte pour cet auteur',
  trop_de_reponses: 'Trop de réponses pour ce fil',
  mention_invalide: 'Mention invalide : personne sans accès à ce dossier',
  mention_trop_nombreuses: 'Trop de mentions dans ce commentaire',
});

function erreur(res, err, contexte) {
  if (err instanceof service.ErreurCommentaire) {
    return res.status(err.status).json({ error: MESSAGES[err.code] || 'Requête invalide', code: err.code });
  }
  logger.error(`[report-commentaires] ${contexte}`, { code: err && err.code, message: err && err.message });
  if (!res.headersSent) res.status(500).json({ error: 'Erreur serveur' });
  return undefined;
}

function corpsObjet(req) {
  return req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {};
}

function acteur(req) {
  return { id: req.user.id, role: req.user.role, ip: req.ip };
}

function creerRouteur(options = {}) {
  const lecture = limiteur(options.lecturesMax ?? LIMITES.lecturesMax);
  const ecriture = limiteur(options.ecrituresMax ?? LIMITES.ecrituresMax);
  const deps = { pool, audit: auditCritical };

  const router = express.Router();
  router.use(authenticate);
  router.param('caseId', caseAccessParam);

  const idUrl = (req, res, next) => {
    if (!service.idValide(req.params.id)) return res.status(404).json({ error: MESSAGES.introuvable, code: 'introuvable' });
    req.params.id = req.params.id.toLowerCase();
    return next();
  };

  router.get('/:caseId/commentaires', lecture, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const brut = req.query.resolus;
    if (brut !== undefined && !Object.prototype.hasOwnProperty.call(FILTRES, brut)) {
      return res.status(400).json({ error: 'Paramètre invalide : resolus', code: 'resolus' });
    }
    try {
      const gele = await reportDocs.geler(pool, req.params.caseId);
      const fils = await service.lireFils(pool, req.params.caseId, gele.ydoc, brut === undefined ? 'tous' : FILTRES[brut]);
      return res.json({ commentaires: fils });
    } catch (err) {
      return erreur(res, err, 'lecture');
    }
  });

  router.get('/:caseId/commentaires/personnes', lecture, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    if (req.query.ids !== undefined) {
      const ids = req.query.q === undefined ? mentions.analyserIds(req.query.ids) : null;
      if (ids === null) return res.status(400).json({ error: 'Paramètre invalide : ids', code: 'ids' });
      try {
        const personnes = await mentions.personnesParIds(pool, req.params.caseId, ids);
        return res.json({ personnes });
      } catch (err) {
        return erreur(res, err, 'personnes');
      }
    }
    const brut = req.query.q;
    if (brut !== undefined && (typeof brut !== 'string' || brut.length > mentions.RECHERCHE_MAX)) {
      return res.status(400).json({ error: 'Paramètre invalide : q', code: 'q' });
    }
    try {
      const personnes = await mentions.listerPersonnes(pool, req.params.caseId, brut ?? '');
      return res.json({ personnes });
    } catch (err) {
      return erreur(res, err, 'personnes');
    }
  });

  router.post('/:caseId/commentaires', ecriture, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const corps = corpsObjet(req);
    try {
      const gele = await reportDocs.geler(pool, req.params.caseId);
      const { id } = await service.creerFil(deps, {
        caseId: req.params.caseId,
        acteur: acteur(req),
        ydoc: gele.ydoc,
        section: corps.section,
        ancreDebut: corps.ancre_debut,
        ancreFin: corps.ancre_fin,
        corps: corps.corps,
      });
      return res.status(201).json({ id });
    } catch (err) {
      return erreur(res, err, 'creation');
    }
  });

  router.post('/:caseId/commentaires/:id/reponses', ecriture, idUrl, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    try {
      const { id } = await service.repondre(deps, {
        caseId: req.params.caseId, acteur: acteur(req), parentId: req.params.id, corps: corpsObjet(req).corps,
      });
      return res.status(201).json({ id });
    } catch (err) {
      return erreur(res, err, 'reponse');
    }
  });

  router.patch('/:caseId/commentaires/:id', ecriture, idUrl, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const corps = corpsObjet(req);
    try {
      const { resolu } = await service.modifier(deps, {
        caseId: req.params.caseId, acteur: acteur(req), id: req.params.id, corps: corps.corps, resolu: corps.resolu,
      });
      return res.json({ ok: true, ...(resolu === null ? {} : { resolu }) });
    } catch (err) {
      return erreur(res, err, 'modification');
    }
  });

  router.delete('/:caseId/commentaires/:id', ecriture, idUrl, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    try {
      await service.supprimer(deps, { caseId: req.params.caseId, acteur: acteur(req), id: req.params.id });
      return res.json({ ok: true });
    } catch (err) {
      return erreur(res, err, 'suppression');
    }
  });

  return router;
}

module.exports = creerRouteur();
module.exports.creerRouteur = creerRouteur;
module.exports.LIMITES = LIMITES;
