const express = require('express');
const crypto = require('crypto');
const { authenticate, requireRole } = require('../middleware/auth');
const { pool } = require('../config/database');
const logger = require('../config/logger').default;
const { ErreurModeleStore, nomValide } = require('../services/reportTemplatesStore');
const { appendAuditRow } = require('../services/auditChain');
const { reserverEcriture, rembourserEcriture, reserverImport, noterRefusImport, reserverExport } = require('../services/reportTemplatesLimite');
const { ErreurDocx } = require('../services/docxImport/erreurs');
const { TAILLE_ARCHIVE_MAX } = require('../services/templateArchive/archive');
const { exporterModele, importerArchive } = require('../services/templateArchive/service');
const { listerExemples, copierExemple } = require('../services/templateArchive/exemples');

const router = express.Router();

const RE_ID = /^\d{1,9}$/;
const TYPES_ZIP = ['application/zip', 'application/x-zip-compressed', 'application/octet-stream'];
const CODES_REFUS_AUDITES = ['modele_invalide', 'description_invalide', 'caractere_interdit', 'logos_quota'];

function refusAudite(err) {
  return err.status === 413 || /^(docx_|archive_)/.test(err.code) || CODES_REFUS_AUDITES.includes(err.code);
}

async function auditerRefus(req, status, code) {
  const details = { code, status, user_id: req.user.id, source: 'archive' };
  if (Buffer.isBuffer(req.body)) {
    details.sha256_archive = crypto.createHash('sha256').update(req.body).digest('hex');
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
    logger.warn('[report-template-partage] refusal audit failed', { err: err && err.message });
  }
}

async function repondreErreur(req, res, err, { importation = false } = {}) {
  if (err instanceof ErreurModeleStore) {
    if (importation && refusAudite(err)) {
      const quota = noterRefusImport(String(req.user.id));
      if (!quota.ok) {
        res.set('Retry-After', String(quota.retryAfter));
        return res.status(429).json({ error: 'Trop d\'imports refuses, reessayer plus tard', code: 'limite_horaire' });
      }
      await auditerRefus(req, err.status, err.code);
    }
    return res.status(err.status).json({ error: err.message, code: err.code, ...(err.code === 'modele_invalide' && err.details ? { details: err.details } : {}) });
  }
  logger.error('[report-template-partage] error:', err && err.message);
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

const refuser = (req, res, err) => repondreErreur(req, res, err, { importation: true });

function verifierEntree(req, res, next) {
  const type = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
  if (!TYPES_ZIP.includes(type)) return refuser(req, res, new ErreurModeleStore(400, 'archive_format', 'Archive .heimdall-template.zip attendue'));
  const declare = Number(req.headers['content-length']);
  if (Number.isFinite(declare) && declare > TAILLE_ARCHIVE_MAX) {
    return refuser(req, res, new ErreurDocx('docx_trop_gros', 'Fichier de 50 Mo au plus'));
  }
  try {
    req.nomModele = nomValide(req.query.nom);
  } catch (err) {
    return repondreErreur(req, res, err);
  }
  return next();
}

const lireCorps = express.raw({ type: () => true, limit: TAILLE_ARCHIVE_MAX, inflate: false });

function corpsBrut(req, res, next) {
  lireCorps(req, res, (err) => {
    if (err && err.type === 'entity.too.large') {
      rembourser(req);
      return refuser(req, res, new ErreurDocx('docx_trop_gros', 'Fichier de 50 Mo au plus'));
    }
    if (err) {
      rembourser(req);
      return refuser(req, res, new ErreurModeleStore(400, 'archive_format', 'Corps illisible'));
    }
    if (!Buffer.isBuffer(req.body) || req.body.length === 0) {
      rembourser(req);
      return refuser(req, res, new ErreurModeleStore(400, 'archive_format', 'Fichier vide'));
    }
    return next();
  });
}

router.get('/exemples', authenticate, requireRole('team_lead', 'admin'), (req, res) => {
  res.status(200).json(listerExemples());
});

router.post('/exemples/:id/copier', authenticate, requireRole('team_lead', 'admin'), limiteEcritures, async (req, res) => {
  try {
    const nom = req.body && typeof req.body === 'object' ? req.body.nom : undefined;
    const template = await copierExemple(pool, req.params.id, { nom, userId: req.user.id, ip: req.ip });
    return res.status(201).json({ template });
  } catch (err) {
    rembourser(req);
    return repondreErreur(req, res, err);
  }
});

router.post('/import-archive', authenticate, requireRole('team_lead', 'admin'), verifierEntree, uneImportation, limiteEcritures, corpsBrut, async (req, res) => {
  req.demarrerTraitement();
  try {
    const resultat = await importerArchive(pool, req.body, { nom: req.nomModele, userId: req.user.id, ip: req.ip });
    return res.status(201).json(resultat);
  } catch (err) {
    return refuser(req, res, err);
  } finally {
    req.libererImport();
  }
});

function limiteExports(req, res, next) {
  const r = reserverExport(String(req.user.id));
  if (r.ok) return next();
  res.set('Retry-After', String(r.retryAfter));
  return res.status(429).json({ error: 'Trop d\'exports de modeles, reessayer plus tard', code: 'limite_horaire' });
}

router.get('/:id/export', authenticate, requireRole('team_lead', 'admin'), limiteExports, async (req, res) => {
  if (!RE_ID.test(req.params.id)) return res.status(404).json({ error: 'Template non trouvé', code: 'modele_introuvable' });
  let numero = null;
  if (req.query.numero !== undefined) {
    if (typeof req.query.numero !== 'string' || !RE_ID.test(req.query.numero) || Number(req.query.numero) < 1) {
      return res.status(400).json({ error: 'Numero de revision invalide', code: 'numero_invalide' });
    }
    numero = Number(req.query.numero);
  }
  try {
    const archive = await exporterModele(pool, Number(req.params.id), numero, { userId: req.user.id, ip: req.ip });
    res.set({
      'Content-Type': 'application/zip',
      'Content-Disposition': `attachment; filename="${archive.nomFichier}"`,
      'Content-Length': String(archive.octets.length),
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'no-store',
    });
    return res.status(200).send(archive.octets);
  } catch (err) {
    return repondreErreur(req, res, err);
  }
});

module.exports = router;
