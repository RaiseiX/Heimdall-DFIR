const crypto = require('crypto');
const express = require('express');
const { pool } = require('../config/database');
const { authenticate, auditCritical } = require('../middleware/auth');
const { caseAccessParam } = require('../middleware/caseAccess');
const logger = require('../config/logger').default;
const reportDocs = require('../services/reportDocRegistry');
const { CLES_SECTIONS, SECTIONS_NARRATIF } = require('../services/reportDraftMigration');
const { FRAGMENT, texteVersBlocs, ecrireBlocs, lireBlocs } = require('../services/reportRichText');
const { produireNarratif, ErreurNarratif } = require('../services/reportAiDraft');
const { toPublicAiError } = require('../services/aiProviders/publicError');
const { hashDepuisYdoc } = require('../services/reportHistoryStore');
const { verifierQuota } = require('../services/reportHistoryQuota');
const templatesStore = require('../services/reportTemplatesStore');
const { sectionsDuModele } = require('../services/reportSectionsModele');
const { planDuModele } = require('../services/reportAi');
const { relecteurEnRevue } = require('../services/reportRevue');
const { PASSAGE_NODE } = require('../services/reportAudienceModel');

const TTL_JETON_MS = 10 * 60 * 1000;
const JETONS_MAX_PAR_UTILISATEUR = 5;
const TEXTE_MAX = 100000;
const NOTES_MAX = 100000;
const MODELE_MAX = 64;
const JETON_RE = /^[0-9a-f]{48}$/;
const INVISIBLES_RE = new RegExp('[\\u0000-\\u001F\\u007F-\\u009F\\u200B-\\u200F\\u202A-\\u202E\\u2066-\\u2069\\uFEFF]', 'g');

const jetons = new Map();
const horloge = { maintenant: () => Date.now() };
const generationsEnCours = new Set();

class ErreurRequete extends Error {
  constructor(message, statut = 400, code = null) {
    super(message);
    this.statut = statut;
    this.code = code;
  }
}

const MESSAGE_REVUE = 'Pendant la revue, le relecteur ne peut que proposer des suggestions.';

async function refuserRelecteurEnRevue(caseId, userId) {
  if (await relecteurEnRevue(pool, caseId, userId)) throw new ErreurRequete(MESSAGE_REVUE, 409, 'revue_suggestion_seule');
}

function enveloppe(fn) {
  return async (req, res) => {
    try {
      await fn(req, res);
    } catch (err) {
      if (err instanceof ErreurRequete) return res.status(err.statut).json(err.code ? { error: err.message, code: err.code } : { error: err.message });
      if (err && err.update && err.code !== 'quota') {
        logger.error('[reportAiFill] enregistrement differe apres edition appliquee en memoire', { chemin: req.path, err: err.message });
        return res.status(503).json({
          error: "L'action est appliquée mais son enregistrement a échoué ; il sera repris automatiquement.",
          code: 'enregistrement_differe',
        });
      }
      if (err && err.code === 'quota') return res.status(507).json({ error: err.message, code: 'quota' });
      logger.error('[reportAiFill] erreur', { chemin: req.path, err: err && err.message });
      if (!res.headersSent) res.status(500).json({ error: 'Erreur interne.' });
      return undefined;
    }
  };
}

function sectionsValides(valeur, { requis }) {
  if (valeur === undefined) {
    if (requis) throw new ErreurRequete('Paramètre requis : sections');
    return undefined;
  }
  if (!Array.isArray(valeur) || valeur.length === 0 || valeur.length > CLES_SECTIONS.length) {
    throw new ErreurRequete('Paramètre invalide : sections');
  }
  const vues = new Set();
  for (const cle of valeur) {
    if (typeof cle !== 'string' || !CLES_SECTIONS.includes(cle) || vues.has(cle)) {
      throw new ErreurRequete('Paramètre invalide : sections');
    }
    vues.add(cle);
  }
  return [...valeur];
}

function modeleBorne(modele) {
  if (typeof modele !== 'string') return null;
  const propre = modele.replace(INVISIBLES_RE, '').slice(0, MODELE_MAX);
  return propre || null;
}

function marquerSpans(spans, modele) {
  return spans.map((s) => ({ ...s, ia: modele }));
}

function marquerIa(blocs, modele) {
  return blocs.map((b) => {
    switch (b.type) {
      case 'paragraph':
      case 'heading':
        return { ...b, spans: marquerSpans(b.spans, modele) };
      case 'bulletList':
      case 'orderedList':
        return { ...b, items: b.items.map((item) => marquerIa(item, modele)) };
      case 'taskList':
        return { ...b, items: b.items.map((item) => ({ ...item, blocs: marquerIa(item.blocs, modele) })) };
      case 'blockquote':
        return { ...b, blocs: marquerIa(b.blocs, modele) };
      case 'table':
        return { ...b, rows: b.rows.map((r) => ({ ...r, cells: r.cells.map((c) => marquerSpans(c, modele)) })) };
      default:
        return b;
    }
  });
}

function sectionVide(fragment) {
  return lireBlocs(fragment).every((b) => b.type === 'paragraph' && b.spans.every((s) => !String(s.text || '').trim()));
}

function hasRestrictedPassage(fragment) {
  return fragment.toArray().some((n) => n.nodeName === PASSAGE_NODE);
}

async function planDuCas(caseId, sections) {
  let contenu;
  try {
    contenu = (await templatesStore.resoudreModele(pool, caseId)).contenu;
  } catch (err) {
    logger.warn('[reportAiFill] modele du rapport illisible, plan par defaut', { caseId, err: err && err.message });
    return null;
  }
  const toutes = sectionsDuModele(contenu);
  if (!toutes.length) return null;
  const plan = planDuModele(toutes.filter((s) => s.reliee).map(({ cle, titre }) => ({ cle, titre })));
  return sections ? plan.filter((e) => sections.includes(e.cle)) : plan;
}

function propositionsDepuis(narratif, sections, ordre) {
  const propositions = {};
  if (!narratif || typeof narratif !== 'object') return propositions;
  const retenues = sections || SECTIONS_NARRATIF;
  for (const cle of ordre || SECTIONS_NARRATIF) {
    if (!SECTIONS_NARRATIF.includes(cle) || !retenues.includes(cle)) continue;
    const brut = Object.prototype.hasOwnProperty.call(narratif, cle) ? narratif[cle] : undefined;
    if (typeof brut !== 'string') continue;
    const texte = brut.slice(0, TEXTE_MAX);
    if (texte.trim()) propositions[cle] = texte;
  }
  return propositions;
}

async function ecrireSections(req, caseId, userId, modele, propositions, { forcer }) {
  const remplies = [];
  const ignorees = [];
  const protectedSections = [];
  let audite = false;
  const taille = Object.values(propositions).reduce((n, t) => n + Buffer.byteLength(t), 0);
  await refuserRelecteurEnRevue(caseId, userId);
  await verifierQuota(pool, caseId, taille * 4);
  const update = await reportDocs.editerAudite(
    pool,
    caseId,
    {
      userId,
      origine: 'ia',
      nature: 'remplissage_ia',
      modele,
      auditer: async (client, ctx) => {
        audite = true;
        await auditCritical(client, userId, 'report_ai_fill', 'case', caseId, {
          case_id: caseId,
          modele,
          sections_remplies: remplies,
          sections_conflits: ignorees,
          ...(protectedSections.length > 0 ? { protected_sections: protectedSections } : {}),
          ...(forcer === undefined ? {} : { forcer }),
          log_seq: ctx.logSeq,
          client_id: ctx.clientId === null ? null : String(ctx.clientId),
          content_hash: hashDepuisYdoc(ctx.ydoc),
          hash_algo: 'sha256-c1',
        }, req.ip);
      },
    },
    (doc) => {
      for (const [cle, texte] of Object.entries(propositions)) {
        const fragment = doc.getXmlFragment(FRAGMENT(cle));
        // AI text is generated from the whole case, so it must never replace restricted content.
        if (hasRestrictedPassage(fragment)) {
          protectedSections.push(cle);
          continue;
        }
        if (!forcer && !sectionVide(fragment)) {
          ignorees.push(cle);
          continue;
        }
        ecrireBlocs(fragment, marquerIa(texteVersBlocs(texte, { newLinks: true }), modele ?? ''));
        remplies.push(cle);
      }
      if (remplies.length > 0) {
        const meta = doc.getMap('meta');
        meta.set('ia_utilisee', true);
        if (modele) meta.set('ia_modele', modele);
      }
    },
  );
  return { remplies, ignorees, protectedSections, update, audite };
}

function diffuser(req, caseId, update) {
  const io = req.app && req.app.locals ? req.app.locals.io : null;
  if (!io || !update || update.length === 0) return;
  io.to(`case:${caseId}`).emit('report:update', { caseId, update: Buffer.from(update).toString('base64') });
}

function purger() {
  const maintenant = horloge.maintenant();
  for (const [cle, entree] of jetons) if (entree.expire <= maintenant) jetons.delete(cle);
}

function creerJeton(userId, caseId, modele, propositions) {
  purger();
  const siens = [...jetons.entries()].filter(([, e]) => e.userId === userId);
  while (siens.length >= JETONS_MAX_PAR_UTILISATEUR) {
    const [ancien] = siens.shift();
    jetons.delete(ancien);
  }
  const jeton = crypto.randomBytes(24).toString('hex');
  jetons.set(jeton, { userId, caseId, modele, propositions, expire: horloge.maintenant() + TTL_JETON_MS });
  return jeton;
}

async function tracer(req, caseId, details) {
  try {
    await auditCritical(pool, req.user.id, 'report_ai_fill', 'case', caseId, { case_id: caseId, ...details }, req.ip);
  } catch (err) {
    logger.error('[reportAiFill] audit report_ai_fill en échec après écriture du brouillon', {
      caseId, userId: req.user.id, err: err && err.message,
    });
    throw err;
  }
}

const router = express.Router();
router.use(authenticate);
router.param('caseId', caseAccessParam);

router.post('/:caseId/ai-fill', enveloppe(async (req, res) => {
  const caseId = String(req.params.caseId).toLowerCase();
  const corps = req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {};
  const sections = sectionsValides(corps.sections, { requis: false });
  if (corps.notes !== undefined && (typeof corps.notes !== 'string' || corps.notes.length > NOTES_MAX)) {
    throw new ErreurRequete('Paramètre invalide : notes');
  }
  const userId = req.user.id;
  await refuserRelecteurEnRevue(caseId, userId);
  const plan = await planDuCas(caseId, sections);
  if (plan && plan.length === 0) return res.json({ remplies: [], conflits: [], jeton: null, modele: null });
  if (generationsEnCours.has(userId)) return res.status(429).json({ error: 'Une génération IA est déjà en cours.' });
  generationsEnCours.add(userId);
  try {
    let resultat;
    try {
      resultat = await produireNarratif(pool, { caseId, userId, ip: req.ip, notes: corps.notes, ...(plan ? { plan } : {}) });
    } catch (err) {
      if (err instanceof ErreurNarratif) {
        if (err.type === 'cas_introuvable') return res.status(404).json({ error: 'Cas non trouvé' });
        if (err.type === 'ia_indisponible') return res.status(503).json({ error: "L'IA n'est pas configurée sur cette instance (OLLAMA_URL absent)." });
        logger.error('[report] ai-fill error:', err.cause && err.cause.message);
        const publique = toPublicAiError(err.cause);
        return res.status(publique.status).json(publique.body);
      }
      logger.error('[report] ai-fill error:', err && err.message);
      return res.status(500).json({ error: 'Échec de la génération IA : ' + (err && err.publique ? err.message : 'service IA indisponible.') });
    }
    const modele = modeleBorne(resultat.modele);
    const cles = plan ? plan.map((e) => e.cle) : undefined;
    const propositions = propositionsDepuis(resultat.narrative, cles || sections, cles);
    let ecrit = null;
    let remplies = [];
    let conflits = [];
    let propositionsConflit = {};
    let protectedSections = [];
    if (Object.keys(propositions).length > 0) {
      ecrit = await ecrireSections(req, caseId, userId, modele, propositions, { forcer: undefined });
      remplies = ecrit.remplies;
      conflits = ecrit.ignorees;
      protectedSections = ecrit.protectedSections;
      propositionsConflit = Object.fromEntries(conflits.map((c) => [c, propositions[c]]));
      diffuser(req, caseId, ecrit.update);
    }
    const jeton = conflits.length > 0 ? creerJeton(userId, caseId, modele, propositionsConflit) : null;
    const protectedDetails = protectedSections.length > 0 ? { protected_sections: protectedSections } : {};
    if (!ecrit || !ecrit.audite) await tracer(req, caseId, { modele, sections_remplies: remplies, sections_conflits: conflits, ...protectedDetails });
    return res.json({ remplies, conflits, jeton, modele, ...(protectedSections.length > 0 ? { protectedSections } : {}) });
  } finally {
    generationsEnCours.delete(userId);
  }
}));

router.post('/:caseId/ai-fill/:jeton', enveloppe(async (req, res) => {
  const caseId = String(req.params.caseId).toLowerCase();
  const jeton = req.params.jeton;
  if (!JETON_RE.test(jeton)) throw new ErreurRequete('Paramètre invalide : jeton');
  const corps = req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {};
  const sections = sectionsValides(corps.sections, { requis: true });
  if (typeof corps.forcer !== 'boolean') throw new ErreurRequete('Paramètre invalide : forcer');
  await refuserRelecteurEnRevue(caseId, req.user.id);
  const entree = jetons.get(jeton);
  if (entree && (entree.userId !== req.user.id || entree.caseId !== caseId)) {
    return res.status(404).json({ error: 'Jeton introuvable.' });
  }
  if (!entree || entree.expire <= horloge.maintenant()) {
    jetons.delete(jeton);
    return res.status(410).json({ error: 'Jeton expiré ou déjà utilisé.' });
  }
  for (const cle of sections) {
    if (!Object.prototype.hasOwnProperty.call(entree.propositions, cle)) {
      throw new ErreurRequete('Paramètre invalide : sections');
    }
  }
  jetons.delete(jeton);
  const choisies = Object.fromEntries(sections.map((c) => [c, entree.propositions[c]]));
  let ecrit;
  try {
    ecrit = await ecrireSections(req, caseId, req.user.id, entree.modele, choisies, { forcer: corps.forcer });
  } catch (err) {
    jetons.set(jeton, entree);
    throw err;
  }
  diffuser(req, caseId, ecrit.update);
  const protectedDetails = ecrit.protectedSections.length > 0 ? { protected_sections: ecrit.protectedSections } : {};
  if (!ecrit.audite) {
    await tracer(req, caseId, {
      modele: entree.modele, sections_remplies: ecrit.remplies, sections_conflits: ecrit.ignorees, forcer: corps.forcer, ...protectedDetails,
    });
  }
  const ignorees = [...ecrit.ignorees, ...ecrit.protectedSections];
  return res.json({ remplies: ecrit.remplies, ignorees, ...(ecrit.protectedSections.length > 0 ? { protectedSections: ecrit.protectedSections } : {}) });
}));

router.jetons = jetons;
router.horloge = horloge;
router.TTL_JETON_MS = TTL_JETON_MS;
router.generationsEnCours = generationsEnCours;

module.exports = router;
