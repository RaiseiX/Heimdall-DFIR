const express = require('express');
const Y = require('yjs');
const { pool } = require('../config/database');
const { authenticate, auditCritical } = require('../middleware/auth');
const { caseAccessParam } = require('../middleware/caseAccess');
const logger = require('../config/logger').default;
const reportDocs = require('../services/reportDocRegistry');
const { loadDraft } = require('../services/reportDraftStore');
const { migrerBrouillon } = require('../services/reportDraftMigration');
const { audienceMetaKey } = require('../services/reportAudienceModel');
const { ALL_SECTION_KEYS, EXTRA_KEYS, sectionTitleKey } = require('../services/reportCustomSections');
const { FRAGMENT } = require('../services/reportRichText');
const { contenuCanonique, hashContenu } = require('../services/reportCanonique');
const { creerVersion, dernierSeq, hashDepuisYdoc } = require('../services/reportHistoryStore');
const {
  NATURES_JOURNAL, ErreurAnnulee, etatA, lireHistorique, attribuerBorne,
} = require('../services/reportHistoryRead');
const { reserverVersionLourde, repondreLimite } = require('../services/reportRateLimite');
const { reconcilierParDossier } = require('../services/reportExportOrphelins');
const { verifierQuota, ErreurVersionsMax, VERSIONS_MANUELLES_MAX } = require('../services/reportHistoryQuota');
const { verifyAuditChain, GENESIS_HASH } = require('../services/auditChain');
const { diffContenus } = require('../services/reportDiff');
const { relecteurEnRevue } = require('../services/reportRevue');
const { liftedRestrictions, restrictionDigest } = require('../services/reportRestrictions');

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SEQ_RE = /^\d{1,18}$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2}(\.\d{1,6})?)?(Z|[+-]\d{2}:?\d{2})?)?$/;
const LIMITE_DEFAUT = 50;
const LIMITE_MAX = 200;
const LIBELLE_MAX = 120;
const DELAI_VERSION_MS = 10000;
const DELAI_REQUETE_LOURDE = '15s';
const LOURDES_MAX = 4;
const ACTIONS_ANCRE = ['report_version_created', 'report_restore'];

const enCours = {
  comparer: new Set(), attribution: new Set(), restauration: new Set(), verifier: new Set(), rejeu: new Set(), historique: new Set(),
};
const lourds = { actifs: 0 };

class ErreurRequete extends Error {
  constructor(message, statut = 400) {
    super(message);
    this.statut = statut;
  }
}

function chaine(valeur, nom) {
  if (valeur === undefined) return undefined;
  if (typeof valeur !== 'string') throw new ErreurRequete(`Paramètre invalide : ${nom}`);
  return valeur;
}

function uuid(valeur, nom) {
  const v = chaine(valeur, nom);
  if (v === undefined) return undefined;
  if (!UUID_RE.test(v)) throw new ErreurRequete(`Paramètre invalide : ${nom}`);
  return v.toLowerCase();
}

function seqValide(valeur, nom) {
  const v = chaine(valeur, nom);
  if (v === undefined || !SEQ_RE.test(v)) throw new ErreurRequete(`Paramètre invalide : ${nom}`);
  return String(BigInt(v));
}

function dateValide(valeur, nom) {
  const v = chaine(valeur, nom);
  if (v === undefined) return undefined;
  const d = DATE_RE.test(v) ? new Date(v.replace(' ', 'T')) : null;
  if (!d || Number.isNaN(d.getTime())) throw new ErreurRequete(`Paramètre invalide : ${nom}`);
  return d;
}

function limiteValide(valeur) {
  const v = chaine(valeur, 'limite');
  if (v === undefined) return LIMITE_DEFAUT;
  if (!/^\d{1,4}$/.test(v)) throw new ErreurRequete('Paramètre invalide : limite');
  const n = Number(v);
  if (n < 1 || n > LIMITE_MAX) throw new ErreurRequete(`Paramètre invalide : limite (1 à ${LIMITE_MAX})`);
  return n;
}

function enveloppe(fn) {
  return async (req, res) => {
    try {
      await fn(req, res);
    } catch (err) {
      if (err instanceof ErreurAnnulee) return undefined;
      if (err instanceof ErreurRequete) return res.status(err.statut).json({ error: err.message });
      if (err && err.update && err.code !== 'quota') {
        logger.error('[reportHistory] enregistrement differe apres edition appliquee en memoire', { chemin: req.path, err: err.message });
        return res.status(503).json({
          error: "L'action est appliquée mais son enregistrement a échoué ; il sera repris automatiquement.",
          code: 'enregistrement_differe',
        });
      }
      if (err && err.code === 'quota') return res.status(507).json({ error: err.message, code: 'quota' });
      if (err && err.code === 'versions_max') return res.status(409).json({ error: err.message, code: 'versions_max' });
      if (err && err.code === '57014') return res.status(503).json({ error: 'Requête trop longue, réessayez plus tard.', code: 'delai' });
      logger.error('[reportHistory] erreur', { chemin: req.path, err: err && err.message });
      if (!res.headersSent) res.status(500).json({ error: 'Erreur interne.' });
      return undefined;
    }
  };
}

function lourde(nom, fn) {
  const traite = enveloppe(fn);
  return async (req, res) => {
    const ensemble = enCours[nom];
    const id = req.user.id;
    if (ensemble.has(id)) return res.status(429).json({ error: 'Une requête de ce type est déjà en cours.' });
    if (lourds.actifs >= LOURDES_MAX) return res.status(429).json({ error: 'Serveur occupé, réessayez dans un instant.', code: 'occupe' });
    ensemble.add(id);
    lourds.actifs += 1;
    const annulation = new AbortController();
    req.signalAnnulation = annulation.signal;
    res.once('close', () => { if (!res.writableFinished) annulation.abort(); });
    try {
      return await traite(req, res);
    } finally {
      ensemble.delete(id);
      lourds.actifs -= 1;
    }
  };
}

const COLONNES_VERSION = `v.id, v.case_id, v.numero, v.nature, v.libelle, v.created_by, v.log_seq::text AS log_seq,
  v.content_hash, v.hash_algo, v.restaure_depuis, v.created_at,
  COALESCE(NULLIF(u.full_name, ''), u.username) AS auteur_nom`;

function versionPublique(ligne) {
  const { auteur_nom: nom, ...reste } = ligne;
  return { ...reste, auteur: reste.created_by ? { id: reste.created_by, nom: nom ?? '' } : null };
}

async function lecture(fn) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN READ ONLY');
    await client.query(`SET LOCAL statement_timeout = '${DELAI_REQUETE_LOURDE}'`);
    const resultat = await fn(client);
    await client.query('COMMIT');
    return resultat;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally {
    client.release();
  }
}

async function lireVersion(caseId, versionId, { avecDonnees = false, contenuSeul = false } = {}) {
  let donnees = '';
  if (avecDonnees) donnees = ', v.ydoc, v.contenu_canonique';
  else if (contenuSeul) donnees = ', v.contenu_canonique';
  const { rows } = await pool.query(
    `SELECT ${COLONNES_VERSION}${donnees} FROM report_versions v LEFT JOIN users u ON u.id = v.created_by
     WHERE v.case_id = $1 AND v.id = $2`,
    [caseId, versionId],
  );
  return rows[0] || null;
}

async function docCourant(caseId) {
  const modificationsExclues = await reportDocs.flushOuPersiste(pool, caseId);
  const doc = new Y.Doc();
  const persiste = await loadDraft(pool, caseId);
  if (persiste) Y.applyUpdate(doc, new Uint8Array(persiste), 'db');
  migrerBrouillon(doc);
  return { doc, modificationsExclues };
}

async function contenuDe(caseId, ref) {
  if (ref === 'courant') {
    const { doc, modificationsExclues } = await docCourant(caseId);
    try {
      return { id: 'courant', contenu: contenuCanonique(doc), modificationsExclues };
    } finally {
      doc.destroy();
    }
  }
  const v = await lireVersion(caseId, ref, { contenuSeul: true });
  if (!v) throw new ErreurRequete('Version introuvable.', 404);
  return {
    id: v.id, numero: v.numero, nature: v.nature, libelle: v.libelle, created_at: v.created_at, contenu: v.contenu_canonique,
  };
}

function refComparaison(valeur, nom) {
  const v = chaine(valeur, nom);
  if (v === undefined) throw new ErreurRequete(`Paramètre requis : ${nom}`);
  if (v === 'courant') return v;
  if (!UUID_RE.test(v)) throw new ErreurRequete(`Paramètre invalide : ${nom}`);
  return v.toLowerCase();
}

function diffuser(req, caseId, evenement, charge) {
  const io = req.app && req.app.locals ? req.app.locals.io : null;
  if (!io) return;
  io.to(`case:${caseId}`).emit(evenement, { caseId, ...charge });
}

const META_CONSERVEE = 'relecture_langue';

function remplacerContenu(cible, source) {
  cible.transact(() => {
    for (const cle of ALL_SECTION_KEYS) {
      const fragment = cible.getXmlFragment(FRAGMENT(cle));
      if (fragment.length > 0) fragment.delete(0, fragment.length);
      const noeuds = source.getXmlFragment(FRAGMENT(cle)).toArray().map((n) => n.clone());
      if (noeuds.length > 0) fragment.insert(0, noeuds);
    }
    const meta = cible.getMap('meta');
    const modele = source.getMap('meta');
    // Text added later under the same key by a stale client must stay restricted.
    const absentes = EXTRA_KEYS.filter((cle) => !modele.has(sectionTitleKey(cle)) && source.getXmlFragment(FRAGMENT(cle)).length === 0);
    const conservees = new Set([META_CONSERVEE, ...absentes.map(audienceMetaKey)]);
    for (const cle of Array.from(meta.keys())) if (!conservees.has(cle) && !modele.has(cle)) meta.delete(cle);
    for (const [cle, valeur] of modele.entries()) if (cle !== META_CONSERVEE) meta.set(cle, valeur);
  });
}

async function nomUtilisateur(id) {
  const { rows } = await pool.query("SELECT COALESCE(NULLIF(full_name, ''), username) AS nom FROM users WHERE id = $1", [id]);
  return rows[0]?.nom ?? '';
}

const router = express.Router();
router.use(authenticate);
router.param('caseId', caseAccessParam);

router.get('/:caseId/historique', lourde('historique', async (req, res) => {
  const q = req.query;
  const filtres = {
    utilisateur: uuid(q.utilisateur, 'utilisateur'),
    section: chaine(q.section, 'section'),
    action: chaine(q.action, 'action'),
    depuis: dateValide(q.depuis, 'depuis'),
    jusqua: dateValide(q.jusqua, 'jusqua'),
    curseur: q.curseur === undefined ? undefined : seqValide(q.curseur, 'curseur'),
  };
  if (filtres.section !== undefined && !ALL_SECTION_KEYS.includes(filtres.section)) throw new ErreurRequete('Paramètre invalide : section');
  if (filtres.action !== undefined && !NATURES_JOURNAL.includes(filtres.action)) throw new ErreurRequete('Paramètre invalide : action');
  const limite = limiteValide(q.limite);
  res.json(await lecture((db) => lireHistorique(db, req.params.caseId.toLowerCase(), filtres, limite, req.signalAnnulation)));
}));

router.get('/:caseId/historique/rejeu', lourde('rejeu', async (req, res) => {
  const seq = seqValide(req.query.seq, 'seq');
  const caseId = req.params.caseId.toLowerCase();
  const { contenu, hash } = await lecture(async (db) => {
    const { doc } = await etatA(db, caseId, seq, { signal: req.signalAnnulation });
    try {
      const texte = contenuCanonique(doc);
      return { contenu: texte, hash: hashContenu(texte) };
    } finally {
      doc.destroy();
    }
  });
  res.json({ seq, contenu: JSON.parse(contenu), hash });
}));

router.get('/:caseId/versions', enveloppe(async (req, res) => {
  reconcilierParDossier(pool, req.params.caseId.toLowerCase());
  const limite = limiteValide(req.query.limite);
  const params = [req.params.caseId.toLowerCase(), limite + 1];
  let curseur = '';
  if (req.query.curseur !== undefined) {
    const brut = chaine(req.query.curseur, 'curseur');
    if (!/^\d{1,9}$/.test(brut)) throw new ErreurRequete('Paramètre invalide : curseur');
    params.push(Number(brut));
    curseur = 'AND v.numero < $3';
  }
  const { rows } = await pool.query(
    `SELECT ${COLONNES_VERSION} FROM report_versions v LEFT JOIN users u ON u.id = v.created_by
     WHERE v.case_id = $1 AND v.nature <> 'technique' ${curseur} ORDER BY v.numero DESC LIMIT $2`,
    params,
  );
  const page = rows.slice(0, limite);
  const suivant = rows.length > limite ? String(page[page.length - 1].numero) : null;
  res.json({ versions: page.map(versionPublique), curseur_suivant: suivant });
}));

router.post('/:caseId/versions', enveloppe(async (req, res) => {
  const caseId = req.params.caseId.toLowerCase();
  const corps = req.body && typeof req.body === 'object' ? req.body : {};
  let libelle = null;
  if (corps.libelle !== undefined && corps.libelle !== null) {
    if (typeof corps.libelle !== 'string') throw new ErreurRequete('Libellé invalide.');
    libelle = corps.libelle.trim();
    if (libelle.length > LIBELLE_MAX) throw new ErreurRequete(`Libellé trop long (${LIBELLE_MAX} caractères maximum).`);
    if (libelle === '') libelle = null;
  }
  const gele = await reportDocs.geler(pool, caseId);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query("SELECT pg_advisory_xact_lock(hashtextextended('report_versions:' || $1::text, 0))", [caseId]);
    const recente = await client.query(
      `SELECT 1 FROM report_versions
       WHERE case_id = $1 AND created_by = $2 AND nature = 'manuelle'
         AND created_at > clock_timestamp() - ($3::int * interval '1 millisecond') LIMIT 1`,
      [caseId, req.user.id, DELAI_VERSION_MS],
    );
    if (recente.rows.length > 0) {
      await client.query('ROLLBACK');
      return res.status(429).json({ error: 'Une version vient d\'être créée. Patientez quelques secondes.' });
    }
    const total = await client.query("SELECT count(*)::int AS n FROM report_versions WHERE case_id = $1 AND nature = 'manuelle'", [caseId]);
    if (total.rows[0].n >= VERSIONS_MANUELLES_MAX) throw new ErreurVersionsMax();
    const version = await creerVersion(client, caseId, {
      nature: 'manuelle', libelle, createdBy: req.user.id, logSeq: gele.logSeq, ydoc: gele.ydoc, ip: req.ip,
    });
    await client.query('COMMIT');
    const publique = versionPublique({ ...version, log_seq: String(version.log_seq), auteur_nom: await nomUtilisateur(req.user.id) });
    diffuser(req, caseId, 'report:version', { version: publique });
    return res.status(201).json({ version: publique, ...(gele.modificationsExclues ? { avertissement: 'modifications_exclues' } : {}) });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally {
    client.release();
  }
}));

router.get('/:caseId/versions/comparer', lourde('comparer', async (req, res) => {
  const caseId = req.params.caseId.toLowerCase();
  const de = refComparaison(req.query.de, 'de');
  const a = refComparaison(req.query.a, 'a');
  const [source, cible] = [await contenuDe(caseId, de), await contenuDe(caseId, a)];
  const { contenu: contenuDeSource, modificationsExclues: exclusDe, ...metaDe } = source;
  const { contenu: contenuCible, modificationsExclues: exclusA, ...metaA } = cible;
  res.json({
    de: metaDe,
    a: metaA,
    ...diffContenus(contenuDeSource, contenuCible),
    ...(exclusDe || exclusA ? { avertissement: 'modifications_exclues' } : {}),
  });
}));

router.get('/:caseId/versions/:versionId', enveloppe(async (req, res) => {
  const versionId = uuid(req.params.versionId, 'versionId');
  const v = await lireVersion(req.params.caseId.toLowerCase(), versionId, { contenuSeul: true });
  if (!v) return res.status(404).json({ error: 'Version introuvable.' });
  const { contenu_canonique: contenu, ...reste } = v;
  return res.json({ version: { ...versionPublique(reste), contenu: JSON.parse(contenu) } });
}));

class UnconfirmedRestrictions extends Error {
  constructor(lifted, digest) {
    super('restrictions_lifted');
    this.lifted = { ...lifted, digest };
  }
}

async function enregistrerRestauration(client, { caseId, source, avantYdoc, avantSeq, apresYdoc, apresSeq, clientId, userId, ip, lifted }) {
  const avant = await creerVersion(client, caseId, {
    nature: 'avant_restauration',
    libelle: `Avant restauration de la version ${source.numero}`,
    createdBy: userId,
    logSeq: avantSeq,
    ydoc: avantYdoc,
    ip,
  });
  const restauration = await creerVersion(client, caseId, {
    nature: 'restauration',
    libelle: `Restauration de la version ${source.numero}`,
    createdBy: userId,
    logSeq: apresSeq,
    ydoc: apresYdoc,
    restaureDepuis: source.id,
    ip,
  });
  await auditCritical(client, userId, 'report_restore', 'report_version', restauration.id, {
    case_id: caseId,
    source_id: source.id,
    source_numero: source.numero,
    avant_id: avant.id,
    restauration_id: restauration.id,
    log_seq: apresSeq === null ? null : String(apresSeq),
    client_id: clientId === null ? null : String(clientId),
    content_hash: restauration.content_hash,
    hash_algo: restauration.hash_algo,
    ...(lifted ? { restrictions_confirmed: true, lifted_sections: lifted.sections, tlp_lifted: lifted.tlp } : {}),
  }, ip);
  return { avant, restauration };
}

const REFUS_REVUE = Object.freeze({
  error: 'Pendant la revue, le relecteur ne peut que proposer des suggestions.',
  code: 'revue_suggestion_seule',
});

router.post('/:caseId/versions/:versionId/restaurer', enveloppe(async (req, res) => {
  const caseId = req.params.caseId.toLowerCase();
  const versionId = uuid(req.params.versionId, 'versionId');
  if (await relecteurEnRevue(pool, caseId, req.user.id)) return res.status(409).json(REFUS_REVUE);
  if (enCours.restauration.has(caseId)) return res.status(409).json({ error: 'Une restauration est déjà en cours pour ce dossier.' });
  enCours.restauration.add(caseId);
  const docs = [];
  let reservation = null;
  try {
    reservation = await reserverVersionLourde(pool, req.user.id);
    if (!reservation.ok) return repondreLimite(res, reservation.retryAfter);
    const source = await lireVersion(caseId, versionId, { avecDonnees: true });
    if (!source || source.nature === 'technique') return res.status(404).json({ error: 'Version introuvable.' });
    await verifierQuota(pool, caseId, source.ydoc.length * 4 + source.contenu_canonique.length * 2);
    const docSource = new Y.Doc();
    docs.push(docSource);
    Y.applyUpdate(docSource, new Uint8Array(source.ydoc));
    let resultat = null;
    let lifted = null;
    if (await relecteurEnRevue(pool, caseId, req.user.id)) return res.status(409).json(REFUS_REVUE);
    const update = await reportDocs.editerAudite(pool, caseId, {
      userId: req.user.id,
      origine: 'restauration',
      nature: 'restauration',
      versionSource: source.id,
      capturerAvant: true,
      auditer: async (client, ctx) => {
        const precedent = await client.query(
          'SELECT COALESCE(MAX(seq), 0)::text AS s FROM report_update_log WHERE case_id = $1 AND seq < $2::bigint',
          [caseId, ctx.logSeq],
        );
        resultat = await enregistrerRestauration(client, {
          caseId,
          source,
          avantYdoc: ctx.avantYdoc,
          avantSeq: precedent.rows[0].s,
          apresYdoc: ctx.ydoc,
          apresSeq: ctx.logSeq,
          clientId: ctx.clientId,
          userId: req.user.id,
          ip: req.ip,
          lifted,
        });
      },
    }, (doc) => {
      // Must run under the document lock to avoid a check-then-write race.
      const found = liftedRestrictions(doc, docSource);
      if (found.sections.length > 0 || found.tlp) {
        const digest = restrictionDigest(doc, found);
        if (req.body?.confirm_restrictions !== digest) throw new UnconfirmedRestrictions(found, digest);
        lifted = found;
      }
      remplacerContenu(doc, docSource);
    });
    if (!resultat) {
      const gele = await reportDocs.geler(pool, caseId);
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        resultat = await enregistrerRestauration(client, {
          caseId, source, avantYdoc: gele.ydoc, avantSeq: gele.logSeq, apresYdoc: gele.ydoc, apresSeq: gele.logSeq,
          clientId: null, userId: req.user.id, ip: req.ip, lifted,
        });
        await client.query('COMMIT');
      } catch (err) {
        await client.query('ROLLBACK').catch(() => undefined);
        throw err;
      } finally {
        client.release();
      }
    }
    const nom = await nomUtilisateur(req.user.id);
    if (update.length > 0) diffuser(req, caseId, 'report:update', { update: Buffer.from(update).toString('base64') });
    diffuser(req, caseId, 'report:restauration', { par: { id: req.user.id, nom }, numero_source: source.numero });
    const pubAvant = versionPublique({ ...resultat.avant, log_seq: String(resultat.avant.log_seq), auteur_nom: nom });
    const pubRestauration = versionPublique({
      ...resultat.restauration,
      log_seq: resultat.restauration.log_seq === null ? null : String(resultat.restauration.log_seq),
      auteur_nom: nom,
    });
    diffuser(req, caseId, 'report:version', { version: pubAvant });
    diffuser(req, caseId, 'report:version', { version: pubRestauration });
    return res.status(201).json({ avant: pubAvant, restauration: pubRestauration });
  } catch (err) {
    if (!(err instanceof UnconfirmedRestrictions)) throw err;
    return res.status(409).json({ error: 'restrictions_lifted', code: 'restrictions_lifted', ...err.lifted });
  } finally {
    if (reservation && reservation.ok) reservation.liberer();
    enCours.restauration.delete(caseId);
    for (const d of docs) d.destroy();
  }
}));

async function ancrage(caseId, version, hashRecalcule) {
  const { rows } = await pool.query(
    `SELECT seq::text AS seq, user_id, action, entity_type, entity_id, details, created_at, prev_hash, hmac, key_id
     FROM audit_log WHERE entity_id = $1 AND action = ANY($2::text[]) ORDER BY seq LIMIT 1`,
    [version.id, ACTIONS_ANCRE],
  );
  if (rows.length === 0) return false;
  const ligne = rows[0];
  const details = typeof ligne.details === 'string' ? JSON.parse(ligne.details) : (ligne.details || {});
  if (details.case_id !== caseId) return false;
  if (details.content_hash !== version.content_hash || details.content_hash !== hashRecalcule) return false;
  if (version.log_seq !== null && details.log_seq !== undefined && details.log_seq !== null && String(details.log_seq) !== String(version.log_seq)) return false;
  const precedente = await pool.query(
    `SELECT hmac FROM audit_log WHERE prev_hash IS NOT NULL AND hmac IS NOT NULL AND seq < $1::bigint ORDER BY seq DESC LIMIT 1`,
    [ligne.seq],
  );
  const depart = precedente.rows[0] ? precedente.rows[0].hmac : GENESIS_HASH;
  const verdict = verifyAuditChain([{
    ...ligne, seq: Number(ligne.seq), details, ts: new Date(ligne.created_at).toISOString(),
  }], depart);
  return verdict.ok === true;
}

router.get('/:caseId/versions/:versionId/verifier', lourde('verifier', async (req, res) => {
  const caseId = req.params.caseId.toLowerCase();
  const versionId = uuid(req.params.versionId, 'versionId');
  const v = await lireVersion(caseId, versionId, { avecDonnees: true });
  if (!v) return res.status(404).json({ error: 'Version introuvable.' });
  const depuisYdoc = hashDepuisYdoc(new Uint8Array(v.ydoc));
  const hashOk = depuisYdoc === v.content_hash && hashContenu(v.contenu_canonique) === v.content_hash;
  let rejeuOk = null;
  if (v.log_seq !== null && v.nature !== 'initiale') {
    rejeuOk = await lecture(async (db) => {
      const { doc: rejoue } = await etatA(db, caseId, v.log_seq, { exclureVersion: v.id, signal: req.signalAnnulation });
      try {
        return hashContenu(contenuCanonique(rejoue)) === v.content_hash;
      } finally {
        rejoue.destroy();
      }
    });
  }
  let ancreOk = null;
  try {
    ancreOk = await ancrage(caseId, v, depuisYdoc);
  } catch (err) {
    logger.error('[reportHistory] verification de l ancrage impossible', { versionId, err: err && err.message });
  }
  return res.json({ hash_ok: hashOk, rejeu_ok: rejeuOk, ancre_ok: ancreOk, ancre_portee: 'ligne' });
}));

router.get('/:caseId/attribution', lourde('attribution', async (req, res) => {
  const caseId = req.params.caseId.toLowerCase();
  const versionId = uuid(req.query.version, 'version');
  let doc;
  let exclues = false;
  let source = { id: 'courant' };
  if (versionId) {
    const v = await lireVersion(caseId, versionId, { avecDonnees: true });
    if (!v) return res.status(404).json({ error: 'Version introuvable.' });
    doc = new Y.Doc();
    Y.applyUpdate(doc, new Uint8Array(v.ydoc));
    source = { id: v.id, numero: v.numero };
  } else {
    ({ doc, modificationsExclues: exclues } = await docCourant(caseId));
  }
  try {
    const { sections, tronque } = await lecture((db) => attribuerBorne(db, caseId, doc));
    return res.json({ source, sections, ...(tronque ? { tronque: true } : {}), ...(exclues ? { avertissement: 'modifications_exclues' } : {}) });
  } finally {
    doc.destroy();
  }
}));

router.enCours = enCours;
router.lourds = lourds;
router.remplacerContenu = remplacerContenu;
module.exports = router;
