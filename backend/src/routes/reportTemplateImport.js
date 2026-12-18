const express = require('express');
const { authenticate, requireRole } = require('../middleware/auth');
const { pool } = require('../config/database');
const logger = require('../config/logger').default;
const { ErreurModeleStore, nomValide } = require('../services/reportTemplatesStore');
const crypto = require('crypto');
const { appendAuditRow } = require('../services/auditChain');
const { reserverEcriture, rembourserEcriture, reserverImport, noterRefusImport } = require('../services/reportTemplatesLimite');
const { importerDocx, TAILLE_DOCX_MAX, ErreurDocx } = require('../services/docxImport');

const router = express.Router();

const TYPE_DOCX = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';
const TYPE_BINAIRE = 'application/octet-stream';

async function auditerRefus(req, status, code) {
  const details = { code, status, user_id: req.user.id };
  if (Buffer.isBuffer(req.body)) {
    details.sha256_docx = crypto.createHash('sha256').update(req.body).digest('hex');
    details.taille = req.body.length;
  } else {
    const declare = Number(req.headers['content-length']);
    if (Number.isFinite(declare) && declare >= 0) details.taille = declare;
  }
  try {
    await appendAuditRow(pool, {
      userId: req.user.id,
      action: 'report_template_import_refused',
      entityType: 'report_template',
      entityId: null,
      details,
      ipAddress: req.ip ?? null,
    });
  } catch (err) {
    logger.warn('[report-template-import] refusal audit failed', { err: err && err.message });
  }
}

async function repondreErreur(req, res, err) {
  if (err instanceof ErreurModeleStore) {
    if (err.status === 413 || /^docx_/.test(err.code)) {
      const quota = noterRefusImport(String(req.user.id));
      if (!quota.ok) {
        res.set('Retry-After', String(quota.retryAfter));
        return res.status(429).json({ error: 'Trop d\'imports refuses, reessayer plus tard', code: 'limite_horaire' });
      }
      await auditerRefus(req, err.status, err.code);
    }
    return res.status(err.status).json({ error: err.message, code: err.code, ...(err.code === 'modele_invalide' && err.details ? { details: err.details } : {}) });
  }
  logger.error('[report-template-import] error:', err && err.message);
  return res.status(500).json({ error: 'Erreur serveur' });
}

function limiteEcritures(req, res, next) {
  const r = reserverEcriture(req.user.id);
  if (r.ok) {
    req.ecritureReservee = true;
    return next();
  }
  res.set('Retry-After', String(r.retryAfter));
  return res.status(429).json({ error: 'Trop d\'ecritures de modeles, reessayer plus tard', code: 'limite_horaire' });
}

function uneImportation(req, res, next) {
  const r = reserverImport(String(req.user.id));
  if (!r.ok) {
    res.set('Retry-After', String(r.retryAfter));
    return res.status(429).json({ error: 'Une importation est deja en cours', code: 'import_en_cours' });
  }
  let traitement = false;
  req.demarrerTraitement = () => { traitement = true; };
  req.libererImport = r.liberer;
  res.on('close', () => { if (!traitement) r.liberer(); });
  return next();
}

function rembourser(req) {
  if (req.ecritureReservee) {
    req.ecritureReservee = false;
    rembourserEcriture(req.user.id);
  }
}

function verifierEntree(req, res, next) {
  const fichier = typeof req.query.fichier === 'string' ? req.query.fichier : '';
  const type = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
  if (/macroenabled/.test(type) || /\.docm$/i.test(fichier)) {
    return repondreErreur(req, res, new ErreurDocx('docx_macros', 'Document avec macros refuse'));
  }
  const accepte = type === TYPE_DOCX || (type === TYPE_BINAIRE && /\.docx$/i.test(fichier));
  if (!accepte) return repondreErreur(req, res, new ErreurDocx('docx_invalide', 'Fichier .docx attendu'));
  const declare = Number(req.headers['content-length']);
  if (Number.isFinite(declare) && declare > TAILLE_DOCX_MAX) {
    return repondreErreur(req, res, new ErreurDocx('docx_trop_gros', 'Fichier de 50 Mo au plus'));
  }
  try {
    req.nomModele = nomValide(req.query.nom);
  } catch (err) {
    return repondreErreur(req, res, err);
  }
  return next();
}

const lireCorps = express.raw({ type: () => true, limit: TAILLE_DOCX_MAX, inflate: false });

function corpsBrut(req, res, next) {
  lireCorps(req, res, (err) => {
    if (err && err.type === 'entity.too.large') {
      rembourser(req);
      return repondreErreur(req, res, new ErreurDocx('docx_trop_gros', 'Fichier de 50 Mo au plus'));
    }
    if (err) {
      rembourser(req);
      return repondreErreur(req, res, new ErreurDocx('docx_invalide', 'Corps illisible'));
    }
    if (!Buffer.isBuffer(req.body) || req.body.length === 0) {
      rembourser(req);
      return repondreErreur(req, res, new ErreurDocx('docx_invalide', 'Fichier vide'));
    }
    return next();
  });
}

router.post('/import-docx', authenticate, requireRole('team_lead', 'admin'), verifierEntree, uneImportation, limiteEcritures, corpsBrut, async (req, res) => {
  req.demarrerTraitement();
  try {
    const resultat = await importerDocx(pool, req.body, { nom: req.nomModele, userId: req.user.id, ip: req.ip });
    return res.status(201).json(resultat);
  } catch (err) {
    return repondreErreur(req, res, err);
  } finally {
    req.libererImport();
  }
});

module.exports = router;
