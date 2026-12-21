const express = require('express');
const rateLimit = require('express-rate-limit');
const { pool } = require('../config/database');
const { authenticate } = require('../middleware/auth');
const { caseAccessParam, utilisateursAvecAcces } = require('../middleware/caseAccess');
const logger = require('../config/logger').default;
const {
  ErreurRevue, STATUTS_REVUE, MOTIF_REVUE_MAX, appliquerTransition, lireRevue, transitionAutorisee, contributeursHumains,
  verifierCoherenceApprobation, emettreRevue,
} = require('../services/reportRevue');
const {
  ErreurDecision, SUGGESTIONS_PAR_APPEL_MAX, decider, listerSuggestionsPageYdoc, journalDecisions, PAGE_DEFAUT, PAGE_MAX,
} = require('../services/reportSuggestions');

const LIMITES = Object.freeze({ lecturesMax: 60, transitionsMax: 20 });
const FENETRE_MS = 60 * 1000;
const JOURNAL_MAX = 200;
const SUGGESTION_ID_RE = /^[0-9a-f]{16}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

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

function repondreErreur(res, err, contexte) {
  if (err instanceof ErreurRevue || err instanceof ErreurDecision) {
    return res.status(err.status).json({ error: err.message, code: err.code, ...(err.details ? { details: err.details } : {}) });
  }
  logger.error(`[report-revue] ${contexte}`, { code: err && err.code, message: err && err.message });
  if (!res.headersSent) res.status(500).json({ error: 'Erreur serveur' });
}

const invalide = (res, code) => res.status(400).json({ error: `Paramètre invalide : ${code}`, code });

function nomAffichable(u) {
  if (!u) return null;
  return u.full_name || u.username || null;
}

async function noms(ids) {
  const uniques = Array.from(new Set(ids.filter(Boolean)));
  if (uniques.length === 0) return new Map();
  const { rows } = await pool.query('SELECT id, full_name, username FROM users WHERE id = ANY($1::uuid[])', [uniques]);
  return new Map(rows.map((r) => [String(r.id), nomAffichable(r)]));
}

const personne = (id, table) => (id ? { id, nom: table.get(String(id)) ?? null } : null);

function calculerPeut(user, revue, livrable) {
  const acteur = { userId: user.id, role: user.role };
  const verdict = (de, vers, independance) => {
    if (revue.statut !== de) return false;
    return transitionAutorisee({ de, vers, acteur, revue, independance }).ok;
  };
  return {
    demander: revue.statut === 'brouillon',
    annuler: verdict('en_relecture', 'brouillon', {}),
    approuver: verdict('en_relecture', 'approuve', { relecteurAcces: true, relecteurIndependant: true }),
    retirer: verdict('approuve', 'brouillon', {}),
    livrer: verdict('approuve', 'livre', { exportFinal: livrable }),
  };
}

async function construireEtat(caseId, user) {
  const revue = await lireRevue(pool, caseId);
  const approuve = (revue.statut === 'approuve' || revue.statut === 'livre') && revue.version_approuvee_id;
  let version = null;
  let livrable = false;
  if (approuve) {
    const v = await pool.query(
      'SELECT id, numero, created_at, created_by FROM report_versions WHERE id = $1 AND case_id = $2',
      [revue.version_approuvee_id, caseId],
    );
    version = v.rows[0] ?? null;
  }
  if (revue.statut === 'approuve' && revue.empreinte_approuvee) {
    const e = await pool.query(
      `SELECT 1 AS un FROM report_versions
        WHERE case_id = $1 AND nature = 'export' AND diffusion = 'finale'
          AND content_hash = $2 AND template_revision_id IS NOT DISTINCT FROM $3
        LIMIT 1`,
      [caseId, revue.empreinte_approuvee, revue.template_revision_approuvee],
    );
    livrable = e.rows.length > 0;
  } else if (revue.statut === 'livre') {
    livrable = true;
  }
  const table = await noms([revue.demandeur_id, revue.relecteur_id, version && version.created_by]);
  return {
    statut: revue.statut,
    revision: revue.revision,
    demandeur: personne(revue.demandeur_id, table),
    relecteur: personne(revue.relecteur_id, table),
    approbation: version
      ? {
        version_id: version.id,
        numero: version.numero ?? null,
        content_hash: revue.empreinte_approuvee,
        template_revision_id: revue.template_revision_approuvee,
        approuve_le: version.created_at instanceof Date ? version.created_at.toISOString() : (version.created_at ?? null),
        approuve_par: personne(version.created_by, table),
      }
      : null,
    peut: calculerPeut(user, revue, livrable),
    livrable,
  };
}

function lireTransition(corps) {
  if (!corps || typeof corps !== 'object' || Array.isArray(corps)) return { code: 'corps' };
  const { vers, relecteur_id: relecteurId, revision, motif, confirmer_commentaires: confirmer } = corps;
  if (typeof vers !== 'string' || !STATUTS_REVUE.includes(vers)) return { code: 'vers' };
  if (!Number.isSafeInteger(revision) || revision < 0) return { code: 'revision' };
  if (relecteurId !== undefined && relecteurId !== null && (typeof relecteurId !== 'string' || !UUID_RE.test(relecteurId))) return { code: 'relecteur_id' };
  if (motif !== undefined && motif !== null) {
    if (typeof motif !== 'string' || motif !== motif.trim() || [...motif].length > MOTIF_REVUE_MAX) return { code: 'motif' };
  }
  if (confirmer !== undefined && typeof confirmer !== 'boolean') return { code: 'confirmer_commentaires' };
  return {
    valeurs: {
      vers,
      revisionAttendue: revision,
      relecteurId: relecteurId ? relecteurId.toLowerCase() : null,
      motif: motif ? motif : null,
      confirmerCommentaires: confirmer === true,
    },
  };
}

function lireDecision(corps) {
  if (!corps || typeof corps !== 'object' || Array.isArray(corps)) return { code: 'corps' };
  const { ids, toutes, decision } = corps;
  if (decision !== 'acceptee' && decision !== 'refusee') return { code: 'decision' };
  if (ids !== undefined && toutes !== undefined) return { code: 'ids' };
  if (toutes !== undefined) {
    if (toutes !== true) return { code: 'toutes' };
    return { valeurs: { toutes: true, decision } };
  }
  if (!Array.isArray(ids) || ids.length === 0 || ids.length > SUGGESTIONS_PAR_APPEL_MAX) return { code: 'ids' };
  if (!ids.every((i) => typeof i === 'string' && SUGGESTION_ID_RE.test(i))) return { code: 'ids' };
  return { valeurs: { ids: [...new Set(ids)], decision } };
}

function entierBorne(valeur, min, max) {
  if (typeof valeur !== 'string' || !/^\d{1,9}$/.test(valeur)) return null;
  const n = Number(valeur);
  return n >= min && n <= max ? n : null;
}

function lirePagination(query) {
  const limite = query.limite === undefined ? PAGE_DEFAUT : entierBorne(query.limite, 1, PAGE_MAX);
  if (limite === null) return { code: 'limite' };
  const apres = query.apres === undefined ? 0 : entierBorne(query.apres, 0, 999999999);
  if (apres === null) return { code: 'apres' };
  return { valeurs: { limite, apres } };
}

function decisionPublique(r) {
  return {
    id: String(r.id),
    suggestion_id: r.suggestion_id,
    type: r.type,
    decision: r.decision,
    extrait: r.extrait,
    section: r.section ?? null,
    log_seq: r.log_seq === null || r.log_seq === undefined ? null : String(r.log_seq),
    auteur: { id: r.auteur_id, nom: r.auteur_nom ?? null },
    decideur: { id: r.decideur_id, nom: r.decideur_nom ?? null },
    created_at: r.created_at instanceof Date ? r.created_at.toISOString() : r.created_at,
  };
}

function diffuserUpdate(req, caseId, update) {
  const io = req.app && req.app.locals ? req.app.locals.io : null;
  if (!io) return;
  io.to(`case:${caseId}`).emit('report:update', { caseId, update: Buffer.from(update).toString('base64') });
}

function creerRouteur(options = {}) {
  const lecture = limiteur(options.lecturesMax ?? LIMITES.lecturesMax);
  const ecriture = limiteur(options.transitionsMax ?? LIMITES.transitionsMax);

  const router = express.Router();
  router.use(authenticate);
  router.param('caseId', caseAccessParam);

  router.get('/:caseId/revue', lecture, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    try {
      const verification = await verifierCoherenceApprobation(pool, req.params.caseId);
      const etat = await construireEtat(req.params.caseId, req.user);
      return res.json({ ...etat, suggestions_en_attente: verification.suggestionsEnAttente });
    } catch (err) {
      return repondreErreur(res, err, 'etat');
    }
  });

  router.post('/:caseId/revue/transitions', ecriture, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const lu = lireTransition(req.body);
    if (!lu.valeurs) return invalide(res, lu.code);
    try {
      await appliquerTransition(pool, {
        caseId: req.params.caseId,
        acteur: { userId: req.user.id, role: req.user.role, systeme: false, ip: req.ip },
        ...lu.valeurs,
      });
      return res.json(await construireEtat(req.params.caseId, req.user));
    } catch (err) {
      return repondreErreur(res, err, 'transition');
    }
  });

  router.get('/:caseId/revue/relecteurs', lecture, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    try {
      const caseId = req.params.caseId;
      const { rows } = await pool.query(
        `SELECT u.id, u.full_name, u.username, u.role FROM users u
          WHERE u.is_active = TRUE AND u.deleted_at IS NULL AND u.id <> $2
            AND ${utilisateursAvecAcces('$1', 'u')}
          ORDER BY COALESCE(u.full_name, u.username), u.id`,
        [caseId, req.user.id],
      );
      const ecrits = await contributeursHumains(pool, caseId);
      const liste = rows.map((u) => {
        const caracteres = ecrits.get(String(u.id)) ?? 0;
        return {
          id: u.id,
          nom: nomAffichable(u),
          role: u.role,
          eligible: caracteres === 0,
          raison: caracteres === 0 ? null : 'a_ecrit',
        };
      });
      return res.json({ relecteurs: liste, vous_avez_ecrit: (ecrits.get(String(req.user.id)) ?? 0) > 0 });
    } catch (err) {
      return repondreErreur(res, err, 'relecteurs');
    }
  });

  router.get('/:caseId/revue/journal', lecture, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    try {
      const { rows } = await pool.query(
        `SELECT * FROM (
           SELECT t.id, t.de, t.vers, t.acteur_id, t.motif, t.content_hash, t.created_at, v.numero AS version_numero,
                  COALESCE(a.full_name, a.username) AS acteur_nom
             FROM report_revue_transitions t
             LEFT JOIN report_versions v ON v.id = t.version_id
             LEFT JOIN users a ON a.id = t.acteur_id
            WHERE t.case_id = $1
            ORDER BY t.id DESC
            LIMIT ${JOURNAL_MAX}
         ) recentes ORDER BY id ASC`,
        [req.params.caseId],
      );
      return res.json({
        transitions: rows.map((r) => ({
          de: r.de,
          vers: r.vers,
          acteur: r.acteur_id ? { id: r.acteur_id, nom: r.acteur_nom ?? null } : null,
          motif: r.motif ?? null,
          version_numero: r.version_numero ?? null,
          content_hash: r.content_hash ? String(r.content_hash).slice(0, 12) : null,
          created_at: r.created_at instanceof Date ? r.created_at.toISOString() : r.created_at,
        })),
      });
    } catch (err) {
      return repondreErreur(res, err, 'journal');
    }
  });

  router.get('/:caseId/suggestions', lecture, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    try {
      const pagination = lirePagination(req.query);
      if (!pagination.valeurs) return invalide(res, pagination.code);
      const caseId = req.params.caseId.toLowerCase();
      const { geler } = require('../services/reportDocRegistry');
      const gele = await geler(pool, caseId);
      const decisions = await journalDecisions(pool, caseId, JOURNAL_MAX);
      return res.json({
        ...listerSuggestionsPageYdoc(gele.ydoc, pagination.valeurs),
        decisions_recentes: decisions.map(decisionPublique),
      });
    } catch (err) {
      return repondreErreur(res, err, 'suggestions');
    }
  });

  router.post('/:caseId/suggestions/decisions', ecriture, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const lu = lireDecision(req.body);
    if (!lu.valeurs) return invalide(res, lu.code);
    try {
      const caseId = req.params.caseId.toLowerCase();
      const resultat = await decider(pool, {
        caseId,
        acteur: { userId: req.user.id, role: req.user.role, ip: req.ip },
        ...lu.valeurs,
        surUpdate: (update) => diffuserUpdate(req, caseId, update),
      });
      if (resultat.decidees > 0) {
        const revue = await lireRevue(pool, caseId);
        emettreRevue({ caseId, revision: revue.revision });
      }
      return res.json(resultat);
    } catch (err) {
      return repondreErreur(res, err, 'decision');
    }
  });

  return router;
}

module.exports = creerRouteur();
module.exports.creerRouteur = creerRouteur;
module.exports.LIMITES = LIMITES;
