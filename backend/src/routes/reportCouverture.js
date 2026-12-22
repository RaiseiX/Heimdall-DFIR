const express = require('express');
const rateLimit = require('express-rate-limit');
const { pool } = require('../config/database');
const { authenticate, auditCritical } = require('../middleware/auth');
const { caseAccessParam } = require('../middleware/caseAccess');
const logger = require('../config/logger').default;
const reportDocs = require('../services/reportDocRegistry');
const { hashDepuisYdoc } = require('../services/reportHistoryStore');
const { couverture, elementDuDossier, idElementValide, raisonValide, condenserValeurs, ECARTS_MAX } = require('../services/reportCouverture');
const { lectureSeule, ErreurMentions } = require('../services/reportMentionsRecherche');
const { resumer, DELAI_VERIFICATION, targetDigest } = require('../services/reportVerificationFinale');
const { ALL_DATA_SECTIONS, parseExportTarget, filterForExport, removalReport, TlpBelowReportError } = require('../services/reportExportTarget');
const { loadAnnexData } = require('../services/reportExportData');
const { resolveAudienceTemplate } = require('../services/reportAudienceTemplates');
const { configDepuisContenu } = require('../services/reportTemplates');

const LIMITES = Object.freeze({ lecturesMax: 60, ecrituresMax: 30 });
const FENETRE_MS = 60 * 1000;
const TYPES = new Set(['evenement', 'ioc', 'preuve']);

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

const introuvable = (res) => res.status(404).json({ error: 'Élément introuvable', code: 'introuvable' });

function erreurServeur(res, err, contexte) {
  if ((err instanceof ErreurMentions && err.status === 503) || (err && err.code === '57014')) {
    if (!res.headersSent) {
      res.set('Retry-After', '2');
      res.status(503).json({ error: 'Service momentanément indisponible', code: 'delai' });
    }
    return undefined;
  }
  logger.error(`[report-couverture] ${contexte}`, { code: err && err.code, message: err && err.message });
  if (!res.headersSent) res.status(500).json({ error: 'Erreur serveur' });
}

async function enTransaction(fn) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const resultat = await fn(client);
    await client.query(resultat && resultat.annuler ? 'ROLLBACK' : 'COMMIT');
    return resultat;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

async function exportCheck(caseId, view) {
  const removed = view.removedPassages.length + view.removedSections.length > 0;
  if (!removed && !view.targeted) return removalReport(view, null, new Set(), null);
  const template = await resolveAudienceTemplate(pool, caseId, view.target.audience);
  const sections = new Set(configDepuisContenu(template.contenu, {}).sections || ALL_DATA_SECTIONS);
  const data = removed ? await loadAnnexData(pool, caseId) : null;
  return removalReport(view, data, sections, template.revision_id);
}

const queryValue = (v) => (v === '' ? null : v);

function creerRouteur(options = {}) {
  const lecturesMax = options.lecturesMax ?? LIMITES.lecturesMax;
  const ecrituresMax = options.ecrituresMax ?? LIMITES.ecrituresMax;
  const lecture = limiteur(lecturesMax);
  const ecriture = limiteur(ecrituresMax);

  const router = express.Router();
  router.use(authenticate);
  router.param('caseId', caseAccessParam);

  router.get('/:caseId/couverture', lecture, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    try {
      const gele = await reportDocs.geler(pool, req.params.caseId);
      const reponse = await lectureSeule(pool, DELAI_VERIFICATION, (client) => couverture(client, req.params.caseId, gele.ydoc));
      return res.json(reponse);
    } catch (err) {
      return erreurServeur(res, err, 'couverture');
    }
  });

  router.get('/:caseId/verification-finale', lecture, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const requested = parseExportTarget(queryValue(req.query.audience), queryValue(req.query.tlp));
    if (!requested) return res.status(400).json({ error: 'Paramètre invalide : public ou TLP', code: 'invalid_target' });
    try {
      const gele = await reportDocs.geler(pool, req.params.caseId);
      const resume = await lectureSeule(pool, DELAI_VERIFICATION, (client) => resumer(client, req.params.caseId, gele.ydoc));
      const view = filterForExport(gele.ydoc, requested);
      const report = await exportCheck(req.params.caseId, view);
      const condenseCompteurs = view.targeted ? targetDigest(resume, view.target, report.template_revision_id) : resume.condenseCompteurs;
      return res.json({ ...resume, condenseCompteurs, export: report });
    } catch (err) {
      if (err instanceof TlpBelowReportError) return res.status(err.status).json({ error: err.message, code: err.code });
      return erreurServeur(res, err, 'verification-finale');
    }
  });

  router.post('/:caseId/couverture/ecarts', ecriture, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const corps = req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {};
    const { type, id, raison } = corps;
    if (typeof type !== 'string' || !TYPES.has(type)) return res.status(400).json({ error: 'Paramètre invalide : type', code: 'type' });
    if (typeof id !== 'string' || id.length < 1 || id.length > 64) return res.status(400).json({ error: 'Paramètre invalide : id', code: 'id' });
    if (!raisonValide(raison)) return res.status(400).json({ error: 'Paramètre invalide : raison', code: 'raison' });
    const caseId = req.params.caseId;
    try {
      const gele = await reportDocs.geler(pool, caseId);
      const empreinte = hashDepuisYdoc(gele.ydoc);
      const resultat = await enTransaction(async (client) => {
        const element = await elementDuDossier(client, caseId, type, id);
        if (!element) return { annuler: true, statut: 404 };
        await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))', [`ecarts:${caseId}`]);
        const actifs = await client.query(
          'SELECT count(*)::int AS n FROM report_couverture_ecarts WHERE case_id = $1 AND retire_le IS NULL',
          [caseId],
        );
        if (Number(actifs.rows[0]?.n ?? 0) >= ECARTS_MAX) return { annuler: true, statut: 409, code: 'trop_d_ecarts' };
        const inseree = await client.query(
          `INSERT INTO report_couverture_ecarts (case_id, element_type, element_id, raison, cree_par, valeurs_sha256)
           VALUES ($1, $2, $3, $4, $5, $6)
           ON CONFLICT (case_id, element_type, element_id) WHERE retire_le IS NULL DO NOTHING
           RETURNING id`,
          [caseId, type, id, raison, req.user.id, condenserValeurs(element.valeurs)],
        );
        if (inseree.rows.length === 0) return { annuler: true, statut: 409, code: 'deja_ecarte' };
        await auditCritical(client, req.user.id, 'report_couverture_ecart', 'case', caseId, {
          case_id: caseId,
          type,
          id,
          raison,
          valeurs: element.valeurs,
          motif: element.motif,
          report_hash: empreinte,
        }, req.ip);
        return { statut: 201 };
      });
      if (resultat.statut === 404) return introuvable(res);
      if (resultat.statut === 409) {
        return res.status(409).json(resultat.code === 'trop_d_ecarts'
          ? { error: 'Trop d’écarts actifs pour ce dossier', code: 'trop_d_ecarts' }
          : { error: 'Élément déjà écarté', code: 'deja_ecarte' });
      }
      return res.status(201).json({ ok: true, type, id });
    } catch (err) {
      return erreurServeur(res, err, 'ecart');
    }
  });

  router.delete('/:caseId/couverture/ecarts/:type/:id', ecriture, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const { type, id } = req.params;
    if (!TYPES.has(type) || !idElementValide(type, id)) return introuvable(res);
    const caseId = req.params.caseId;
    try {
      const resultat = await enTransaction(async (client) => {
        const retiree = await client.query(
          `UPDATE report_couverture_ecarts SET retire_par = $4, retire_le = NOW()
            WHERE case_id = $1 AND element_type = $2 AND element_id = $3 AND retire_le IS NULL
            RETURNING raison, cree_par, cree_le`,
          [caseId, type, id, req.user.id],
        );
        if (retiree.rows.length === 0) return { annuler: true, statut: 404 };
        const ligne = retiree.rows[0];
        await auditCritical(client, req.user.id, 'report_couverture_ecart_retire', 'case', caseId, {
          case_id: caseId,
          type,
          id,
          raison: ligne.raison,
          ecart_cree_par: ligne.cree_par ?? null,
          ecart_cree_le: ligne.cree_le instanceof Date ? ligne.cree_le.toISOString() : (ligne.cree_le ?? null),
        }, req.ip);
        return { statut: 200 };
      });
      if (resultat.statut === 404) return introuvable(res);
      return res.json({ ok: true });
    } catch (err) {
      return erreurServeur(res, err, 'ecart-retire');
    }
  });

  return router;
}

module.exports = creerRouteur();
module.exports.creerRouteur = creerRouteur;
module.exports.LIMITES = LIMITES;
