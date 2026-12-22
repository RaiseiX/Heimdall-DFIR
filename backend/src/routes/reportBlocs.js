const express = require('express');
const rateLimit = require('express-rate-limit');
const { pool } = require('../config/database');
const { authenticate } = require('../middleware/auth');
const { caseAccessParam } = require('../middleware/caseAccess');
const logger = require('../config/logger').default;
const { lectureSeule } = require('../services/reportMentionsRecherche');
const {
  estTypeBloc, refBlocValide, construireBloc, blocValide, identiteActeur,
  BLOCS_DOC_MAX, CARNET_TEXTE_OCTETS_MAX, TITRE_MAX,
} = require('../services/reportBlocsModele');
const { recalculerFige, fraicheurParEmpreintePool, texteCarnetSuffisant, DELAI_BLOCS } = require('../services/reportBlocsFige');

const LIMITES = Object.freeze({ figeMax: 120, fraicheurMax: 60 });
const FENETRE_MS = 60 * 1000;
const HEX64_RE = /^[0-9a-f]{64}$/;
const HORS_DOSSIER = Object.freeze({ error: 'Élément introuvable', code: 'bloc_hors_dossier' });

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
const invalide = (res, code) => res.status(400).json({ error: `Paramètre invalide : ${code}`, code });

function lireDemandeFige(corps) {
  if (!objet(corps) || !estTypeBloc(corps.type)) return null;
  if (corps.type === 'carnet') {
    const { titre, texte } = corps;
    if (typeof titre !== 'string' || titre.length < 1 || titre.length > TITRE_MAX) return null;
    if (typeof texte !== 'string' || texte.length < 1 || Buffer.byteLength(texte, 'utf8') > CARNET_TEXTE_OCTETS_MAX) return null;
    return { type: 'carnet', ref: null, titre, texte };
  }
  if (!refBlocValide(corps.type, corps.ref)) return null;
  return { type: corps.type, ref: corps.ref };
}

function lireDemandeFraicheur(corps) {
  const liste = objet(corps) ? corps.blocs : undefined;
  if (!Array.isArray(liste) || liste.length < 1 || liste.length > BLOCS_DOC_MAX) return null;
  const sortie = [];
  for (const b of liste) {
    if (!objet(b) || !estTypeBloc(b.type) || !refBlocValide(b.type, b.ref)) return null;
    if (typeof b.empreinte !== 'string' || !HEX64_RE.test(b.empreinte)) return null;
    sortie.push({ type: b.type, ref: b.ref, empreinte: b.empreinte });
  }
  return sortie;
}

const estDelai = (err) => !!err && err.status === 503 && err.code === 'delai';
const delaiDepasse = (res) => res.status(503).json({ error: 'Délai dépassé', code: 'delai' });

function creerRouteur(options = {}) {
  const figeMax = options.figeMax ?? LIMITES.figeMax;
  const fraicheurMax = options.fraicheurMax ?? LIMITES.fraicheurMax;
  const router = express.Router();
  router.use(authenticate);
  router.param('caseId', caseAccessParam);

  router.post('/:caseId/blocs/fige', limiteur(figeMax), async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const demande = lireDemandeFige(req.body);
    if (!demande) return invalide(res, 'bloc');
    const maintenant = new Date();
    try {
      let figeDemande;
      if (demande.type === 'carnet') {
        figeDemande = { titre: demande.titre, texte: demande.texte, auteur: identiteActeur(req.user), date: maintenant.toISOString() };
      }
      const recalcul = await lectureSeule(pool, DELAI_BLOCS, (client) => recalculerFige(client, req.params.caseId, demande.type, demande.ref, figeDemande));
      if (recalcul.statut === 'hors_dossier' || (recalcul.statut === 'invalide' && demande.type === 'carnet')) {
        return res.status(404).json(HORS_DOSSIER);
      }
      if (recalcul.statut !== 'ok') return res.status(422).json({ error: 'Valeur non figeable', code: 'bloc_fige_invalide' });
      if (demande.type === 'carnet' && !texteCarnetSuffisant(recalcul.fige.texte)) {
        return res.status(422).json({ error: 'Valeur non figeable', code: 'bloc_fige_invalide' });
      }
      const bloc = construireBloc(demande.type, demande.ref, recalcul.fige, maintenant.toISOString().replace(/\.\d{3}Z$/, 'Z'));
      if (!blocValide(bloc)) return res.status(422).json({ error: 'Valeur non figeable', code: 'bloc_fige_invalide' });
      return res.json(bloc);
    } catch (err) {
      if (estDelai(err)) return delaiDepasse(res);
      logger.error('[report-blocs] fige', { code: err && err.code, message: err && err.message });
      return res.status(500).json({ error: 'Erreur serveur' });
    }
  });

  router.post('/:caseId/blocs/fraicheur', limiteur(fraicheurMax), async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const blocs = lireDemandeFraicheur(req.body);
    if (!blocs) return invalide(res, 'blocs');
    try {
      const statuts = await fraicheurParEmpreintePool(pool, req.params.caseId, blocs);
      return res.json({ statuts });
    } catch (err) {
      if (estDelai(err)) return delaiDepasse(res);
      logger.error('[report-blocs] fraicheur', { code: err && err.code, message: err && err.message });
      return res.status(500).json({ error: 'Erreur serveur' });
    }
  });

  return router;
}

module.exports = creerRouteur();
module.exports.creerRouteur = creerRouteur;
module.exports.LIMITES = LIMITES;
