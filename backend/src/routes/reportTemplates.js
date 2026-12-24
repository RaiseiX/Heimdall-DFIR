const express = require('express');
const { authenticate, requireRole, auditCritical } = require('../middleware/auth');
const { caseAccessParam, ELEVATED } = require('../middleware/caseAccess');
const { pool } = require('../config/database');
const logger = require('../config/logger').default;
const store = require('../services/reportTemplatesStore');
const { reserverEcriture, reserverApercu } = require('../services/reportTemplatesLimite');
const { validerContenu, jsonCanonique } = require('../services/reportTemplates');
const crypto = require('crypto');
const { genererApercu } = require('../services/reportApercuModele');
const { POLICES, empreintePolice, empreintesPolice, lirePoliceVerifiee } = require('../services/reportFonts');
const { geometrie, pageLayout } = require('../services/reportGeometrie');
const { resoudreStyle, styleVersCss, styleVersPdf, resoudrePalette, paletteVersCss } = require('../services/reportStyle');
const { lire: lireConfiance } = require('../services/reportConfiance');
const { verifierCoherenceApprobation } = require('../services/reportRevue');
const audienceTemplates = require('../services/reportAudienceTemplates');
const { AUDIENCES } = require('../services/reportAudienceModel');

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

const POLICE_INTROUVABLE = { error: 'Police introuvable', code: 'police_introuvable' };

router.get('/polices', (req, res) => {
  res.json(Object.entries(POLICES).map(([cle, p]) => ({
    cle, famille: p.famille, classe: p.classe, fichiers: { ...p.fichiers }, empreintes: empreintesPolice(cle),
  })));
});

router.get('/polices/:fichier', async (req, res) => {
  try {
    const octets = await lirePoliceVerifiee(req.params.fichier);
    if (!octets) return res.status(404).json(POLICE_INTROUVABLE);
    const versionnee = typeof req.query.v === 'string' && req.query.v === empreintePolice(req.params.fichier);
    res.set({
      'Content-Type': 'font/ttf',
      'Content-Length': String(octets.length),
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': versionnee ? 'private, max-age=31536000, immutable' : 'private, no-cache',
    });
    return res.end(octets);
  } catch (err) {
    if (err && err.message === 'police_alteree') {
      logger.error('[report-templates] police alteree sur le disque');
      return res.status(500).json({ error: 'Police alteree', code: 'police_alteree' });
    }
    return repondreErreur(res, 'font', err);
  }
});

router.use('/polices', (err, req, res, next) => {
  if (err && err.status === 400 && err instanceof URIError) return res.status(404).json(POLICE_INTROUVABLE);
  return next(err);
});

router.get('/affaires/:caseId/style', async (req, res) => {
  try {
    if (!(await store.dossierExiste(pool, req.params.caseId))) {
      return res.status(404).json({ error: 'Dossier introuvable', code: 'dossier_introuvable' });
    }
    const resolu = await store.resoudreModele(pool, req.params.caseId);
    const style = resoudreStyle(resolu.contenu);
    const polices = style
      ? styleVersPdf(style).cles.map((cle) => ({
        cle, famille: POLICES[cle].famille, fichiers: { ...POLICES[cle].fichiers }, empreintes: empreintesPolice(cle),
      }))
      : [];
    const modele = { id: resolu.template_id, nom: resolu.nom, numero: resolu.numero, source: resolu.source };
    const palette = resoudrePalette(resolu.contenu);
    const css = { ...styleVersCss(style, geometrie(resolu.contenu)), ...paletteVersCss(palette) };
    const neutralisation = { confiance: lireConfiance(resolu.contenu && resolu.contenu.neutralisation ? resolu.contenu.neutralisation.confiance : null) };
    return res.json({ revision_id: resolu.revision_id, css, page: pageLayout(resolu.contenu), palette, polices, modele, neutralisation });
  } catch (err) {
    return repondreErreur(res, 'style', err);
  }
});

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
    const result = await store.definirDefaut(pool, id, acteur(req));
    await recheckAllApprovals();
    return res.json(result);
  } catch (err) {
    return repondreErreur(res, 'default', err);
  }
});

function parseAudienceSelection(req, res) {
  const entries = Object.entries(corps(req));
  const selection = {};
  for (const [audience, value] of entries) {
    const id = value === null ? null : idDansCorps(value);
    if (!AUDIENCES.includes(audience) || (value !== null && id === null)) break;
    selection[audience] = id;
  }
  if (entries.length === 0 || Object.keys(selection).length !== entries.length) {
    res.status(400).json({ error: `Expected ${AUDIENCES.join(', ')} with a template id or null`, code: 'invalid_audiences' });
    return null;
  }
  return selection;
}

router.put('/default/audiences', administrateur, limiteEcritures, async (req, res) => {
  try {
    const selection = parseAudienceSelection(req, res);
    if (!selection) return undefined;
    const result = await audienceTemplates.setDefaultAudienceTemplates(pool, selection, acteur(req));
    await recheckAllApprovals();
    return res.json(result);
  } catch (err) {
    return repondreErreur(res, 'audience-default', err);
  }
});

router.get('/cases/:caseId/audiences', async (req, res) => {
  try {
    if (!(await store.dossierExiste(pool, req.params.caseId))) {
      return res.status(404).json({ error: 'Dossier introuvable', code: 'dossier_introuvable' });
    }
    return res.json(await audienceTemplates.getCaseAudienceTemplates(pool, req.params.caseId));
  } catch (err) {
    return repondreErreur(res, 'case-audiences', err);
  }
});

router.put('/cases/:caseId/audiences', ecriture, limiteEcritures, async (req, res) => {
  try {
    const selection = parseAudienceSelection(req, res);
    if (!selection) return undefined;
    const result = await audienceTemplates.setCaseAudienceTemplates(pool, req.params.caseId, selection, acteur(req));
    await reverifierApprobation(req.params.caseId);
    return res.json(result);
  } catch (err) {
    return repondreErreur(res, 'case-audiences', err);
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

async function reverifierApprobation(caseId) {
  try {
    await verifierCoherenceApprobation(pool, caseId);
  } catch (err) {
    logger.error('[report-templates] approval re-check failed:', err && err.message);
  }
}

async function recheckAllApprovals() {
  try {
    const { rows } = await pool.query("SELECT case_id FROM report_revues WHERE statut IN ('approuve', 'livre')");
    for (const { case_id: caseId } of rows) await reverifierApprobation(caseId);
  } catch (err) {
    logger.error('[report-templates] approval re-check failed:', err && err.message);
  }
}

router.put('/affaires/:caseId', ecriture, limiteEcritures, async (req, res) => {
  try {
    const brut = corps(req).template_id;
    if (brut === undefined) return res.status(400).json({ error: 'template_id requis', code: 'template_id_invalide' });
    const id = brut === null ? null : idDansCorps(brut);
    if (brut !== null && id === null) return res.status(400).json({ error: 'template_id invalide', code: 'template_id_invalide' });
    const resultat = await store.definirModeleAffaire(pool, req.params.caseId, id, acteur(req));
    await reverifierApprobation(req.params.caseId);
    return res.json(resultat);
  } catch (err) {
    return repondreErreur(res, 'case-template', err);
  }
});

router.put('/affaires/:caseId/rapport', ecriture, limiteEcritures, async (req, res) => {
  try {
    const b = corps(req);
    if (b.revision_id === undefined || (b.revision_id !== null && typeof b.revision_id !== 'string')) {
      return res.status(400).json({ error: 'revision_id requis (identifiant ou null)', code: 'revision_id_invalide' });
    }
    const resultat = await store.choisirRevisionRapport(pool, req.params.caseId, b.revision_id, acteur(req));
    await reverifierApprobation(req.params.caseId);
    return res.json(resultat);
  } catch (err) {
    return repondreErreur(res, 'case-report-revision', err);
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
      nom: b.name, description: b.description, baseNumero: b.base_numero, ...entreeContenu(b), ...acteur(req),
    });
    return res.status(modele.inchangee ? 200 : 201).json(modele);
  } catch (err) {
    return repondreErreur(res, 'revise', err);
  }
});

router.post('/:id/apercu', ecriture, async (req, res) => {
  let reservation = null;
  try {
    const id = idModele(req, res);
    if (id === null) return undefined;
    const existe = await pool.query('SELECT 1 FROM report_templates WHERE id = $1', [id]);
    if (existe.rowCount === 0) return res.status(404).json(INTROUVABLE);
    const r = reserverApercu(req.user.id);
    if (!r.ok) {
      res.set('Retry-After', String(r.retryAfter));
      return res.status(429).json({ error: 'Trop d\'apercus, reessayer plus tard', code: r.code });
    }
    reservation = r;
    const contenuApercu = corps(req).contenu;
    const validation = validerContenu(contenuApercu, { assets: await store.assetsDuModele(pool, id) });
    if (!validation.ok) {
      return res.status(400).json({ error: 'Contenu de modele invalide', code: 'contenu_invalide', details: validation.erreurs });
    }
    await auditCritical(pool, req.user.id, 'report_template_preview', 'report_template', null, {
      template_id: id,
      content_sha256: crypto.createHash('sha256').update(jsonCanonique(contenuApercu)).digest('hex'),
    }, req.ip);
    const pdf = await genererApercu(pool, id, contenuApercu);
    res.status(200);
    res.set({ 'Content-Type': 'application/pdf', 'Content-Disposition': 'inline', 'Cache-Control': 'no-store', 'Content-Length': String(pdf.length) });
    return res.end(pdf);
  } catch (err) {
    return repondreErreur(res, 'preview', err);
  } finally {
    if (reservation) reservation.liberer();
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
