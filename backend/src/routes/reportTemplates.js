const express = require('express');
const { authenticate, requireRole } = require('../middleware/auth');
const { caseAccessParam, ELEVATED } = require('../middleware/caseAccess');
const { pool } = require('../config/database');
const logger = require('../config/logger').default;
const store = require('../services/reportTemplatesStore');
const { reserverEcriture } = require('../services/reportTemplatesLimite');

const router = express.Router();
router.use(authenticate);
router.param('caseId', caseAccessParam);

const ecriture = requireRole('team_lead', 'admin');
const administrateur = requireRole('admin');

const RE_ID = /^\d{1,9}$/;
const RE_ENTIER = /^\d{1,9}$/;
const INTROUVABLE = { error: 'Template non trouvé', code: 'modele_introuvable' };

const corps = (req) => (req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {});
const acteur = (req) => ({ userId: req.user.id, ip: req.ip });

function repondreErreur(res, chemin, err) {
  if (err instanceof store.ErreurModeleStore) {
    const sortie = { error: err.message, code: err.code };
    if (err.details) sortie.details = err.details;
    return res.status(err.status).json(sortie);
  }
  logger.error(`[report-templates] ${chemin} error:`, err && err.message);
  return res.status(500).json({ error: 'Erreur serveur' });
}

function limiteEcritures(req, res, next) {
  const r = reserverEcriture(req.user.id);
  if (r.ok) return next();
  res.set('Retry-After', String(r.retryAfter));
  return res.status(429).json({ error: 'Trop d\'ecritures de modeles, reessayer plus tard', code: 'limite_horaire' });
}

function pagination(req, res, defaut) {
  const { limite, curseur } = req.query;
  let l = defaut;
  let c = null;
  if (limite !== undefined) {
    if (typeof limite !== 'string' || !RE_ENTIER.test(limite) || Number(limite) < 1 || Number(limite) > store.LIMITE_MAX) {
      res.status(400).json({ error: `limite entre 1 et ${store.LIMITE_MAX}`, code: 'pagination_invalide' });
      return null;
    }
    l = Number(limite);
  }
  if (curseur !== undefined) {
    if (typeof curseur !== 'string' || !RE_ENTIER.test(curseur) || Number(curseur) < 1) {
      res.status(400).json({ error: 'curseur invalide', code: 'pagination_invalide' });
      return null;
    }
    c = Number(curseur);
  }
  return { limite: l, curseur: c };
}

function envoyerPage(res, page) {
  if (page.suivant !== null) res.set('X-Next-Cursor', String(page.suivant));
  return res.json(page.rows);
}

function idModele(req, res) {
  if (!RE_ID.test(String(req.params.id))) {
    res.status(404).json(INTROUVABLE);
    return null;
  }
  return Number(req.params.id);
}

function idDansCorps(valeur) {
  if (typeof valeur === 'number' && Number.isInteger(valeur) && valeur > 0 && valeur <= 999999999) return valeur;
  if (typeof valeur === 'string' && RE_ID.test(valeur)) return Number(valeur);
  return null;
}

router.get('/', async (req, res) => {
  try {
    const archives = req.query.archives === '1' || req.query.archives === 'true';
    if (archives && !ELEVATED.has(req.user.role)) {
      return res.status(403).json({ error: 'Accès non autorisé' });
    }
    const p = pagination(req, res, store.LIMITE_DEFAUT_LISTE);
    if (!p) return undefined;
    return envoyerPage(res, await store.listerModeles(pool, { archives, ...p }));
  } catch (err) {
    return repondreErreur(res, 'list', err);
  }
});

router.put('/defaut', administrateur, limiteEcritures, async (req, res) => {
  try {
    const id = idDansCorps(corps(req).template_id);
    if (id === null) return res.status(400).json({ error: 'template_id requis', code: 'template_id_invalide' });
    return res.json(await store.definirDefaut(pool, id, acteur(req)));
  } catch (err) {
    return repondreErreur(res, 'default', err);
  }
});

router.get('/affaires/:caseId/resolu', async (req, res) => {
  try {
    if (!(await store.dossierExiste(pool, req.params.caseId))) {
      return res.status(404).json({ error: 'Dossier introuvable', code: 'dossier_introuvable' });
    }
    return res.json(await store.resoudreModele(pool, req.params.caseId));
  } catch (err) {
    return repondreErreur(res, 'resolve', err);
  }
});

router.put('/affaires/:caseId', ecriture, limiteEcritures, async (req, res) => {
  try {
    const brut = corps(req).template_id;
    if (brut === undefined) return res.status(400).json({ error: 'template_id requis', code: 'template_id_invalide' });
    const id = brut === null ? null : idDansCorps(brut);
    if (brut !== null && id === null) return res.status(400).json({ error: 'template_id invalide', code: 'template_id_invalide' });
    return res.json(await store.definirModeleAffaire(pool, req.params.caseId, id, acteur(req)));
  } catch (err) {
    return repondreErreur(res, 'case-template', err);
  }
});

async function archiveePourLecteur(req, id) {
  if (ELEVATED.has(req.user.role)) return false;
  const { rows } = await pool.query('SELECT archive_le FROM report_templates WHERE id = $1', [id]);
  return Boolean(rows[0] && rows[0].archive_le);
}

router.get('/:id', async (req, res) => {
  try {
    const id = idModele(req, res);
    if (id === null) return undefined;
    const modele = await store.lireModele(pool, id);
    if (!modele || (modele.archive_le && !ELEVATED.has(req.user.role))) return res.status(404).json(INTROUVABLE);
    return res.json(modele);
  } catch (err) {
    return repondreErreur(res, 'get', err);
  }
});

router.get('/:id/revisions', async (req, res) => {
  try {
    const id = idModele(req, res);
    if (id === null) return undefined;
    if (await archiveePourLecteur(req, id)) return res.status(404).json(INTROUVABLE);
    const p = pagination(req, res, store.LIMITE_DEFAUT_REVISIONS);
    if (!p) return undefined;
    const page = await store.listerRevisions(pool, id, p);
    if (!page) return res.status(404).json(INTROUVABLE);
    return envoyerPage(res, page);
  } catch (err) {
    return repondreErreur(res, 'revisions', err);
  }
});

router.get('/:id/revisions/:numero', async (req, res) => {
  try {
    const id = idModele(req, res);
    if (id === null) return undefined;
    if (!RE_ID.test(String(req.params.numero))) return res.status(404).json({ error: 'Revision introuvable', code: 'revision_introuvable' });
    if (await archiveePourLecteur(req, id)) return res.status(404).json(INTROUVABLE);
    const revision = await store.lireRevision(pool, id, Number(req.params.numero));
    if (!revision) return res.status(404).json({ error: 'Revision introuvable', code: 'revision_introuvable' });
    return res.json(revision);
  } catch (err) {
    return repondreErreur(res, 'revision', err);
  }
});

function entreeContenu(b) {
  const sortie = {};
  if (b.contenu !== undefined) sortie.contenu = b.contenu;
  if (b.config !== undefined) sortie.configLegacy = b.config;
  return sortie;
}

router.post('/', ecriture, limiteEcritures, async (req, res) => {
  try {
    const b = corps(req);
    const modele = await store.creerModele(pool, {
      nom: b.name, description: b.description, ...entreeContenu(b), ...acteur(req),
    });
    return res.status(201).json(modele);
  } catch (err) {
    return repondreErreur(res, 'create', err);
  }
});

router.post('/:id/revisions', ecriture, limiteEcritures, async (req, res) => {
  try {
    const id = idModele(req, res);
    if (id === null) return undefined;
    const b = corps(req);
    const modele = await store.reviserModele(pool, id, {
      nom: b.name, description: b.description, ...entreeContenu(b), ...acteur(req),
    });
    return res.status(modele.inchangee ? 200 : 201).json(modele);
  } catch (err) {
    return repondreErreur(res, 'revise', err);
  }
});

router.post('/:id/archive', ecriture, limiteEcritures, async (req, res) => {
  try {
    const id = idModele(req, res);
    if (id === null) return undefined;
    return res.json(await store.archiverModele(pool, id, acteur(req)));
  } catch (err) {
    return repondreErreur(res, 'archive', err);
  }
});

router.put('/:id', ecriture, limiteEcritures, async (req, res) => {
  try {
    const id = idModele(req, res);
    if (id === null) return undefined;
    const b = corps(req);
    if (b.contenu === undefined && b.config === undefined) {
      return res.json(await store.majIdentiteModele(pool, id, { nom: b.name, description: b.description, ...acteur(req) }));
    }
    const modele = await store.reviserModele(pool, id, {
      nom: b.name, description: b.description, ...entreeContenu(b), ...acteur(req),
    });
    return res.json(modele);
  } catch (err) {
    return repondreErreur(res, 'update', err);
  }
});

router.delete('/:id', ecriture, limiteEcritures, async (req, res) => {
  try {
    const id = idModele(req, res);
    if (id === null) return undefined;
    await store.archiverModele(pool, id, acteur(req));
    return res.json({ deleted: true, archived: true });
  } catch (err) {
    return repondreErreur(res, 'delete', err);
  }
});

module.exports = router;
