const express = require('express');
const rateLimit = require('express-rate-limit');
const { pool } = require('../config/database');
const { authenticate } = require('../middleware/auth');
const { caseAccessParam } = require('../middleware/caseAccess');
const logger = require('../config/logger').default;
const {
  lectureSeule, rechercherMentions, ErreurMentions, DELAI_RECHERCHE, LIMITE_DEFAUT, LIMITE_MAX,
} = require('../services/reportMentionsRecherche');
const { TYPES_IOC, assainirLibelle } = require('../services/reportMentionsModele');
const { refValide, estTypeLien } = require('../services/reportLiensModele');
const { resoudreLiens, LIENS_RESOLUTION_MAX, DELAI_RESOLUTION } = require('../services/reportLiensResolution');
const { lireCourants } = require('../services/reportLiensVersion');
const { verifierTermes, validerTermes } = require('../services/reportCoherenceTermes');

const LIMITES = Object.freeze({ recherchesMax: 120, resolutionsMax: 30, termesMax: 30 });
const FENETRE_MS = 60 * 1000;
const Q_MAX = 256;
const Q_RECHERCHE_MIN = 2;
const Q_RECHERCHE_MAX = 128;
const EVT_DIRECT_RE = /^evt:([1-9]\d{0,18})$/;
const CONTROLES_RE = new RegExp('[\\u0000-\\u001F\\u007F-\\u009F\\u200B-\\u200F\\u2028\\u2029\\u202A-\\u202E\\u2066-\\u2069\\uFEFF]');

const echapper = (q) => q.replace(/[\\%_]/g, '\\$&');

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
  logger.error(`[report-liens] ${contexte}`, { code: err && err.code, message: err && err.message });
  return res.status(500).json({ error: 'Erreur serveur' });
}

function lireParametres(query) {
  const type = query ? query.type : undefined;
  if (typeof type !== 'string' || !estTypeLien(type)) throw new ErreurMentions(400, 'type');
  const brut = query.q === undefined ? '' : query.q;
  if (typeof brut !== 'string') throw new ErreurMentions(400, 'q');
  const q = brut.trim();
  if (q.length > Q_MAX || CONTROLES_RE.test(q)) throw new ErreurMentions(400, 'q');
  if (type !== 'evenement' && (q.length < Q_RECHERCHE_MIN || q.length > Q_RECHERCHE_MAX)) throw new ErreurMentions(400, 'q');
  let limite = LIMITE_DEFAUT;
  if (query.limite !== undefined) {
    const texte = typeof query.limite === 'string' ? query.limite : '';
    if (!/^\d{1,3}$/.test(texte)) throw new ErreurMentions(400, 'limite');
    limite = Number(texte);
    if (limite < 1 || limite > LIMITE_MAX) throw new ErreurMentions(400, 'limite');
  }
  return { type, q, limite };
}

function itemDe(courant, libelle) {
  const ref = { t: courant.t, id: courant.id, v: courant.v };
  if (courant.t === 'evenement' && courant.d !== undefined) ref.d = courant.d;
  if (courant.t === 'preuve' && courant.sha256 !== undefined) ref.h = courant.sha256;
  const item = { ref, libelle: libelle || courant.libelle };
  if (courant.ts !== undefined) item.ts = courant.ts;
  if (courant.sha256 !== undefined) item.sha256 = courant.sha256;
  return item;
}

async function candidatsEvenement(db, caseId, p) {
  const direct = EVT_DIRECT_RE.exec(p.q);
  const titres = new Map();
  const ids = [];
  if (direct) {
    ids.push(direct[1]);
  } else {
    const { rows } = await db.query(
      `SELECT artifact_ref, title FROM timeline_bookmarks
        WHERE case_id = $1 AND artifact_ref ~ '^evt:[1-9][0-9]{0,18}$' AND ($2::text = '' OR title ILIKE $3 ESCAPE '\\')
        ORDER BY created_at DESC, id LIMIT $4`,
      [caseId, p.q, `%${echapper(p.q)}%`, p.limite],
    );
    for (const r of rows) {
      const id = String(r.artifact_ref).slice(4);
      if (titres.has(id)) continue;
      titres.set(id, assainirLibelle(r.title ?? ''));
      ids.push(id);
    }
  }
  const courants = await lireCourants(db, caseId, ids.map((id) => ({ t: 'evenement', id })));
  const items = [];
  for (const id of ids) {
    const c = courants.get(`evenement:${id}`);
    if (c) items.push(itemDe(c, titres.get(id)));
  }
  return items;
}

async function candidatsRecherche(caseId, p) {
  const types = p.type === 'ioc' ? [...TYPES_IOC] : ['preuve'];
  const reponse = await rechercherMentions(pool, caseId, { q: p.q, types, limite: p.limite, curseur: null });
  const refs = reponse.resultats.map((r) => ({ t: p.type, id: r.id }));
  const courants = await lectureSeule(pool, DELAI_RECHERCHE, (client) => lireCourants(client, caseId, refs));
  const items = [];
  for (const r of reponse.resultats) {
    const c = courants.get(`${p.type}:${r.id}`);
    if (c) items.push(itemDe(c, r.libelle));
  }
  return items;
}

function creerRouteur(options = {}) {
  const recherchesMax = options.recherchesMax ?? LIMITES.recherchesMax;
  const resolutionsMax = options.resolutionsMax ?? LIMITES.resolutionsMax;
  const termesMax = options.termesMax ?? LIMITES.termesMax;
  const termesEnCours = new Set();

  const router = express.Router();
  router.use(authenticate);
  router.param('caseId', caseAccessParam);

  router.get('/:caseId/liens/candidats', limiteur(recherchesMax, 'limite'), async (req, res) => {
    res.set('Cache-Control', 'no-store');
    let parametres;
    try {
      parametres = lireParametres(req.query);
    } catch (err) {
      return repondreErreur(res, err, 'candidats');
    }
    try {
      const items = parametres.type === 'evenement'
        ? await lectureSeule(pool, DELAI_RECHERCHE, (client) => candidatsEvenement(client, req.params.caseId, parametres))
        : await candidatsRecherche(req.params.caseId, parametres);
      return res.json({ items });
    } catch (err) {
      return repondreErreur(res, err, 'candidats');
    }
  });

  router.post('/:caseId/liens/resolution', limiteur(resolutionsMax, 'limite'), async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const corps = req.body;
    const liste = corps && typeof corps === 'object' ? corps.refs : undefined;
    if (!Array.isArray(liste) || liste.length < 1 || liste.length > LIENS_RESOLUTION_MAX || !liste.every(refValide)) {
      return res.status(400).json({ error: 'Paramètre invalide : refs', code: 'refs' });
    }
    try {
      const reponse = await lectureSeule(pool, DELAI_RESOLUTION, (client) => resoudreLiens(client, req.params.caseId, liste));
      return res.json(reponse);
    } catch (err) {
      return repondreErreur(res, err, 'resolution');
    }
  });

  router.post('/:caseId/coherence/termes', limiteur(termesMax, 'limite'), async (req, res) => {
    res.set('Cache-Control', 'no-store');
    let termes;
    try {
      termes = validerTermes(req.body && typeof req.body === 'object' ? req.body.termes : undefined);
    } catch (err) {
      return repondreErreur(res, err, 'termes');
    }
    const cleUtilisateur = String(req.user.id);
    if (termesEnCours.has(cleUtilisateur)) {
      res.set('Retry-After', '1');
      return res.status(429).json({ error: 'Trop de requêtes', code: 'limite' });
    }
    termesEnCours.add(cleUtilisateur);
    try {
      return res.json(await verifierTermes(pool, req.params.caseId, termes));
    } catch (err) {
      return repondreErreur(res, err, 'termes');
    } finally {
      termesEnCours.delete(cleUtilisateur);
    }
  });

  return router;
}

module.exports = creerRouteur();
module.exports.creerRouteur = creerRouteur;
module.exports.LIMITES = LIMITES;
