'use strict';

const crypto = require('crypto');
const Y = require('yjs');
const encoding = require('lib0/encoding');
const decoding = require('lib0/decoding');
const {
  applyAwarenessUpdate,
  encodeAwarenessUpdate,
  removeAwarenessStates,
} = require('y-protocols/awareness');
const { ALL_SECTION_KEYS } = require('../services/reportCustomSections');
const { validerUpdateRapport, blocsFusionnesValides } = require('../services/reportUpdateValidator');
const { teinte } = require('./reportPresence');
const { lierClient, lireLiaisons, dernierSeq } = require('../services/reportHistoryStore');
const mentionsResolution = require('../services/reportMentionsResolution');
const liensResolution = require('../services/reportLiensResolution');
const blocsFige = require('../services/reportBlocsFige');
const analysesService = require('../services/reportAnalyses');
const { identiteActeur } = require('../services/reportBlocsModele');
const { lectureSeule } = require('../services/reportMentionsRecherche');
const reportImages = require('../services/reportImages');
const { appendAuditRow } = require('../services/auditChain');
const { surRevueModifiee, contexteRevue } = require('../services/reportRevue');
const { surCommentairesModifies } = require('../services/reportCommentaires');
const { createUpdateQueue } = require('./updateQueue');

const PROTOCOLE_RAPPORT = 4;
const CLIENTS_MAX_PAR_UPDATE = 8;
const UNKNOWN_DELETION_RETRIES = 10;
const TAILLE_MAX_UPDATE = 1_000_000;
const TAILLE_MAX_AWARENESS = 8_000;
const AWARENESS_MAX_PAR_SECONDE = 20;
const UPDATES_MAX_PAR_SECONDE = 30;
const OCTETS_MAX_PAR_SECONDE = 2_000_000;
const TAILLE_MAX_DOCUMENT = 10_000_000;
const INTERVALLE_MESURE_MS = 1000;
const TNAME_MAX = 64;
const CLES_POSITION = new Set(['type', 'tname', 'item', 'assoc']);
const CLES_SECTION = new Set(ALL_SECTION_KEYS);
const LIAISONS_NON_CONFIRMEES_MAX = 2;
const LIAISONS_NON_CONFIRMEES_MAX_UTILISATEUR = 20;
const BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/;
const MENTIONS_AUDIT_MAX = 20;
const IMAGES_AUDIT_MAX = 20;
const EXCEPTIONS_AUDIT_MAX = 20;
const LIENS_AUDIT_MAX = 20;
const AJOUTS_AUDIT_MAX = 500;
const POSES_SOURCE_PAR_MINUTE_MAX = 60;
const BLOCS_VERIFIES_PAR_MINUTE_MAX = 120;
const EXCEPTIONS_PAR_MINUTE_MAX = 30;
const FENETRE_EXCEPTIONS_MS = 60_000;
const LIMITES_EXCEPTIONS_NETTOYAGE = 500;
const DELAI_APPARTENANCE = '3s';

const normaliser = (id) => (typeof id === 'string' ? id.toLowerCase() : id);
const salle = (caseId) => `case:${caseId}`;
const enBase64 = (octets) => Buffer.from(octets).toString('base64');
const tailles = new Map();
const updateQueue = createUpdateQueue();
const seqEnCours = new Map();
const reclamationsEnCours = new Map();
const nonConfirmeesGlobales = new Map();
const FENETRE_NON_CONFIRMEES_DEFAUT_MS = 60 * 60 * 1000;
let fenetreNonConfirmeesMs = FENETRE_NON_CONFIRMEES_DEFAUT_MS;
const INTERVALLE_AUDIT_MENTIONS_DEFAUT_MS = 10_000;
let intervalleAuditMentionsMs = INTERVALLE_AUDIT_MENTIONS_DEFAUT_MS;

function reglerIntervalleAuditMentions(ms) {
  intervalleAuditMentionsMs = ms === undefined ? INTERVALLE_AUDIT_MENTIONS_DEFAUT_MS : ms;
}

function reglerFenetreNonConfirmees(ms) {
  fenetreNonConfirmeesMs = ms === undefined ? FENETRE_NON_CONFIRMEES_DEFAUT_MS : ms;
}

const cleNonConfirmee = (caseId, userId) => `${caseId}:${userId}`;

const limitesExceptions = new Map();

function purgerLimitesExceptions(maintenant) {
  for (const [cle, instants] of limitesExceptions) {
    while (instants.length > 0 && instants[0] <= maintenant - FENETRE_EXCEPTIONS_MS) instants.shift();
    if (instants.length === 0) limitesExceptions.delete(cle);
  }
}

function reserverOperationsException(caseId, userId, nombre) {
  const maintenant = Date.now();
  if (limitesExceptions.size > LIMITES_EXCEPTIONS_NETTOYAGE) purgerLimitesExceptions(maintenant);
  const cle = cleNonConfirmee(caseId, userId);
  const instants = limitesExceptions.get(cle) || [];
  while (instants.length > 0 && instants[0] <= maintenant - FENETRE_EXCEPTIONS_MS) instants.shift();
  if (instants.length + nombre > EXCEPTIONS_PAR_MINUTE_MAX) {
    if (instants.length === 0) limitesExceptions.delete(cle);
    else limitesExceptions.set(cle, instants);
    return false;
  }
  for (let i = 0; i < nombre; i += 1) instants.push(maintenant);
  limitesExceptions.set(cle, instants);
  return true;
}

const limitesLiens = new Map();

function reserverPosesSource(caseId, userId, nombre) {
  const maintenant = Date.now();
  if (limitesLiens.size > LIMITES_EXCEPTIONS_NETTOYAGE) {
    for (const [cle, instants] of limitesLiens) {
      while (instants.length > 0 && instants[0] <= maintenant - FENETRE_EXCEPTIONS_MS) instants.shift();
      if (instants.length === 0) limitesLiens.delete(cle);
    }
  }
  const cle = cleNonConfirmee(caseId, userId);
  const instants = limitesLiens.get(cle) || [];
  while (instants.length > 0 && instants[0] <= maintenant - FENETRE_EXCEPTIONS_MS) instants.shift();
  if (instants.length + nombre > POSES_SOURCE_PAR_MINUTE_MAX) {
    if (instants.length === 0) limitesLiens.delete(cle);
    else limitesLiens.set(cle, instants);
    return false;
  }
  for (let i = 0; i < nombre; i += 1) instants.push(maintenant);
  limitesLiens.set(cle, instants);
  return true;
}

const limitesBlocs = new Map();

function reserverBlocsVerifies(caseId, userId, nombre) {
  const maintenant = Date.now();
  if (limitesBlocs.size > LIMITES_EXCEPTIONS_NETTOYAGE) {
    for (const [cle, instants] of limitesBlocs) {
      while (instants.length > 0 && instants[0] <= maintenant - FENETRE_EXCEPTIONS_MS) instants.shift();
      if (instants.length === 0) limitesBlocs.delete(cle);
    }
  }
  const cle = cleNonConfirmee(caseId, userId);
  const instants = limitesBlocs.get(cle) || [];
  while (instants.length > 0 && instants[0] <= maintenant - FENETRE_EXCEPTIONS_MS) instants.shift();
  if (instants.length + nombre > BLOCS_VERIFIES_PAR_MINUTE_MAX) {
    if (instants.length === 0) limitesBlocs.delete(cle);
    else limitesBlocs.set(cle, instants);
    return false;
  }
  for (let i = 0; i < nombre; i += 1) instants.push(maintenant);
  limitesBlocs.set(cle, instants);
  return true;
}

function reinitialiserLimiteBlocs() {
  limitesBlocs.clear();
}

const INTERVALLE_AUDIT_SUGGESTION_MS = 5000;
const limitesAuditSuggestion = new Map();

function reserverAuditSuggestion(caseId, userId) {
  const maintenant = Date.now();
  if (limitesAuditSuggestion.size > LIMITES_EXCEPTIONS_NETTOYAGE) {
    for (const [cle, instant] of limitesAuditSuggestion) {
      if (maintenant - instant >= INTERVALLE_AUDIT_SUGGESTION_MS) limitesAuditSuggestion.delete(cle);
    }
  }
  const cle = cleNonConfirmee(String(caseId).toLowerCase(), String(userId).toLowerCase());
  const dernier = limitesAuditSuggestion.get(cle);
  if (dernier !== undefined && maintenant - dernier < INTERVALLE_AUDIT_SUGGESTION_MS) return false;
  limitesAuditSuggestion.set(cle, maintenant);
  return true;
}

function reinitialiserLimiteSuggestion() {
  limitesAuditSuggestion.clear();
}

function reinitialiserLimiteLiens() {
  limitesLiens.clear();
}

function reinitialiserLimiteExceptions() {
  limitesExceptions.clear();
}

function nonConfirmeesActives(caseId, userId) {
  const cle = cleNonConfirmee(caseId, userId);
  const ensemble = nonConfirmeesGlobales.get(cle);
  if (!ensemble) return 0;
  const maintenant = Date.now();
  for (const [id, expire] of ensemble) if (expire <= maintenant) ensemble.delete(id);
  if (ensemble.size === 0) nonConfirmeesGlobales.delete(cle);
  return ensemble.size;
}

function memoriserNonConfirmee(caseId, userId, id) {
  const cle = cleNonConfirmee(caseId, userId);
  let ensemble = nonConfirmeesGlobales.get(cle);
  if (!ensemble) { ensemble = new Map(); nonConfirmeesGlobales.set(cle, ensemble); }
  ensemble.set(id, Date.now() + fenetreNonConfirmeesMs);
}

function oublierNonConfirmee(caseId, userId, id) {
  const cle = cleNonConfirmee(caseId, userId);
  const ensemble = nonConfirmeesGlobales.get(cle);
  if (!ensemble) return;
  ensemble.delete(id);
  if (ensemble.size === 0) nonConfirmeesGlobales.delete(cle);
}

function reinitialiserLiaisonsNonConfirmees() {
  nonConfirmeesGlobales.clear();
}

const entierSur = (v) => Number.isSafeInteger(v) && v >= 0;
const objetSimple = (v) => v !== null && typeof v === 'object' && !Array.isArray(v) && (Object.getPrototypeOf(v) === Object.prototype || Object.getPrototypeOf(v) === null);

function identifiantValide(id) {
  if (id === null) return true;
  if (!objetSimple(id)) return false;
  const cles = Object.keys(id);
  return cles.length === 2 && cles.includes('client') && cles.includes('clock') && entierSur(id.client) && entierSur(id.clock);
}

function positionValide(pos) {
  if (!objetSimple(pos)) return false;
  for (const cle of Object.keys(pos)) if (!CLES_POSITION.has(cle)) return false;
  const { type, tname, item, assoc } = pos;
  if (type !== undefined && !identifiantValide(type)) return false;
  if (item !== undefined && !identifiantValide(item)) return false;
  if (tname !== undefined && tname !== null && (typeof tname !== 'string' || tname.length > TNAME_MAX)) return false;
  if (assoc !== undefined && assoc !== null && !Number.isInteger(assoc)) return false;
  return true;
}

function curseurValide(cursor) {
  if (!objetSimple(cursor)) return false;
  const cles = Object.keys(cursor);
  if (cles.length !== 2 || !cles.includes('anchor') || !cles.includes('head')) return false;
  return positionValide(cursor.anchor) && positionValide(cursor.head);
}

function tailleDocument(caseId, doc) {
  const maintenant = Date.now();
  const mesure = tailles.get(caseId);
  if (mesure && maintenant - mesure.instant < INTERVALLE_MESURE_MS) return mesure.taille;
  const taille = Y.encodeStateAsUpdate(doc).length;
  tailles.set(caseId, { instant: maintenant, taille });
  return taille;
}

function dernierSeqPartage(pool, caseId) {
  let promesse = seqEnCours.get(caseId);
  if (!promesse) {
    promesse = dernierSeq(pool, caseId).finally(() => { seqEnCours.delete(caseId); });
    seqEnCours.set(caseId, promesse);
  }
  return promesse;
}

function identifiantAudit(mention) {
  if (mention.type === 'hote' || mention.type === 'compte' || mention.type === 'chemin') {
    return crypto.createHash('sha256').update(String(mention.id), 'utf8').digest('hex').slice(0, 16);
  }
  return mention.id;
}

function exceptionsPourAudit(exceptions) {
  const parSection = new Map();
  for (const e of exceptions) {
    if (!parSection.has(e.section)) parSection.set(e.section, []);
    parSection.get(e.section).push(e);
  }
  return Array.from(parSection, ([section, liste]) => ({
    section,
    operations: liste.slice(0, EXCEPTIONS_AUDIT_MAX).map((e) => {
      const operation = { op: e.op, valeur_sha256: crypto.createHash('sha256').update(e.valeur, 'utf8').digest('hex') };
      if (e.op === 'pose') operation.raison = e.raison;
      return operation;
    }),
    total: liste.length,
  }));
}

function mentionsPourAudit(mentions) {
  const vues = new Set();
  const liste = [];
  for (const m of mentions) {
    const id = identifiantAudit(m);
    const cle = `${m.type}:${id}`;
    if (vues.has(cle)) continue;
    vues.add(cle);
    liste.push({ type: m.type, id });
    if (liste.length >= MENTIONS_AUDIT_MAX) break;
  }
  return liste;
}

function liensPourAudit(liens) {
  return liens.slice(0, LIENS_AUDIT_MAX).map((r) => ({ t: r.t, id: String(r.id).slice(0, 16) }));
}

function blocsPourAudit(blocs) {
  return blocs.slice(0, LIENS_AUDIT_MAX).map((b) => ({
    type: b.type,
    id: String(b.ref !== null && typeof b.ref === 'object' ? b.ref.id : b.ref ?? '').slice(0, 16),
  }));
}

function blocsAjoutesPourAudit(blocs) {
  return blocs.slice(0, AJOUTS_AUDIT_MAX).map((b) => ({
    type: b.type,
    id: String(b.ref !== null && typeof b.ref === 'object' ? b.ref.id : b.ref ?? '').slice(0, 16),
    empreinte: b.empreinte,
  }));
}

function analysesPourAudit(analyses) {
  return analyses.slice(0, LIENS_AUDIT_MAX).map((a) => ({ type: a.type, id: String(a.instantane).slice(0, 36) }));
}

function analysesAjoutesPourAudit(analyses) {
  return analyses.slice(0, AJOUTS_AUDIT_MAX).map((a) => ({ type: a.type, id: String(a.instantane).slice(0, 36), empreinte: a.empreinte }));
}

function decoderAwareness(update) {
  const decoder = decoding.createDecoder(new Uint8Array(Buffer.from(update, 'base64')));
  const nombre = decoding.readVarUint(decoder);
  if (nombre !== 1) return null;
  const clientId = decoding.readVarUint(decoder);
  const clock = decoding.readVarUint(decoder);
  const brut = JSON.parse(decoding.readVarString(decoder));
  if (decoding.hasContent(decoder)) return null;
  return { clientId, clock, etat: brut };
}

function encoderAwareness(clientId, clock, etat) {
  const encoder = encoding.createEncoder();
  encoding.writeVarUint(encoder, 1);
  encoding.writeVarUint(encoder, clientId);
  encoding.writeVarUint(encoder, clock);
  encoding.writeVarString(encoder, JSON.stringify(etat));
  return encoding.toUint8Array(encoder);
}

function brancherRapport({ socket, pool, registre, presence, guard, user, logger = null, retirer = null }) {
  const abonnements = new Set();
  const awaitingRejoin = new Map();
  const unknownDeletions = new Map();
  const nonConfirmees = new Set();
  let dernierAuditMention = null;
  let dernierAuditImage = null;
  let refusImagesSupprimes = 0;
  let refusSupprimes = 0;
  let dernierAuditException = null;
  let refusExceptionsSupprimes = 0;
  let dernierAuditLien = null;
  let refusLiensSupprimes = 0;
  let dernierAuditBloc = null;
  let refusBlocsSupprimes = 0;
  let dernierAuditAjoutBloc = null;
  let ajoutsBlocsSupprimes = 0;
  let dernierAuditAnalyse = null;
  let refusAnalysesSupprimes = 0;
  let dernierAuditAjoutAnalyse = null;
  let ajoutsAnalysesSupprimes = 0;
  let fenetre = { debut: 0, compte: 0 };
  const seau = { instant: Date.now(), jetons: UPDATES_MAX_PAR_SECONDE, octets: OCTETS_MAX_PAR_SECONDE };

  const debitAutorise = (longueur) => {
    const maintenant = Date.now();
    const ecoule = Math.max(0, maintenant - seau.instant) / 1000;
    seau.instant = maintenant;
    seau.jetons = Math.min(UPDATES_MAX_PAR_SECONDE, seau.jetons + ecoule * UPDATES_MAX_PAR_SECONDE);
    seau.octets = Math.min(OCTETS_MAX_PAR_SECONDE, seau.octets + ecoule * OCTETS_MAX_PAR_SECONDE);
    if (seau.jetons < 1 || seau.octets < longueur) return false;
    seau.jetons -= 1;
    seau.octets -= longueur;
    return true;
  };

  const dansLaSalle = (caseId) => socket.rooms.has(salle(caseId));

  const appartient = (lien) => lien && lien.origine === 'editeur' && lien.userId !== null && String(lien.userId) === String(user.id);

  const verifierCache = (cache, ids) => {
    const inconnus = [];
    for (const id of ids) {
      const lien = cache.get(id);
      if (!lien) inconnus.push(id);
      else if (!appartient(lien)) return { ok: false, inconnus };
    }
    return { ok: true, inconnus };
  };

  const reclamerClients = async (caseId, ids) => {
    const cache = presence.liaisonsDurables(caseId);
    const premier = verifierCache(cache, ids);
    if (!premier.ok) return false;
    if (premier.inconnus.length === 0) return true;
    for (const id of premier.inconnus) {
      const cle = `${caseId}:${id}:${user.id}`;
      let attente = reclamationsEnCours.get(cle);
      if (!attente) {
        attente = (async () => {
          const lues = await lireLiaisons(pool, caseId, [id]);
          const existante = lues.get(String(id));
          if (existante) return { userId: existante.user_id, origine: existante.origine, cree: false };
          if (nonConfirmees.size >= LIAISONS_NON_CONFIRMEES_MAX) return null;
          if (nonConfirmeesActives(caseId, user.id) >= LIAISONS_NON_CONFIRMEES_MAX_UTILISATEUR) return null;
          const ligne = await lierClient(pool, caseId, id, { userId: user.id, origine: 'editeur' });
          return { userId: ligne.user_id, origine: ligne.origine, cree: true };
        })().finally(() => { reclamationsEnCours.delete(cle); });
        reclamationsEnCours.set(cle, attente);
      }
      let lien;
      try {
        lien = await attente;
      } catch (err) {
        if (!err || err.code !== 'quota') throw err;
        socket.emit('report:error', { caseId, code: 'quota' });
        if (typeof registre.tracerRefusLiaison === 'function') {
          Promise.resolve(registre.tracerRefusLiaison(pool, caseId, user?.id ?? null)).catch((errTrace) => {
            if (logger) logger.warn('[report] quota refusal audit failed', { caseId, err: errTrace?.message });
          });
        }
        return 'quota';
      }
      if (!lien || !appartient(lien)) return false;
      if (lien.cree) {
        nonConfirmees.add(id);
        memoriserNonConfirmee(caseId, user.id, id);
      }
      cache.set(id, lien);
    }
    return true;
  };

  const retirerEcouteurJournal = typeof registre.surJournalEcrit === 'function'
    ? registre.surJournalEcrit((poolFlush, caseId) => {
      if (!abonnements.has(caseId) || !dansLaSalle(caseId)) return;
      dernierSeqPartage(poolFlush, caseId).then((seq) => {
        if (abonnements.has(caseId) && dansLaSalle(caseId)) socket.emit('report:historique', { caseId, seq });
      }).catch((err) => {
        if (logger) logger.warn('[report] history seq failed', { caseId, err: err?.message });
      });
    })
    : null;

  const retirerEcouteurRevue = surRevueModifiee(({ caseId, revision }) => {
    if (abonnements.has(caseId) && dansLaSalle(caseId)) socket.emit('report:revue', { caseId, revision });
  });

  const retirerEcouteurCommentaires = surCommentairesModifies(({ caseId }) => {
    if (abonnements.has(caseId) && dansLaSalle(caseId)) socket.emit('report:commentaires', { caseId });
  });

  const retirerEcouteurQuota = typeof registre.surQuotaRefuse === 'function'
    ? registre.surQuotaRefuse((_poolFlush, caseId) => {
      if (abonnements.has(caseId) && dansLaSalle(caseId)) socket.emit('report:error', { caseId, code: 'quota' });
    })
    : null;

  const limite = () => {
    const maintenant = Date.now();
    if (maintenant - fenetre.debut >= 1000) fenetre = { debut: maintenant, compte: 0 };
    fenetre.compte += 1;
    return fenetre.compte <= AWARENESS_MAX_PAR_SECONDE;
  };

  const etatAwareness = (caseId) => {
    const awareness = presence.awarenessDe(caseId);
    const clients = Array.from(awareness.getStates().keys());
    return enBase64(encodeAwarenessUpdate(awareness, clients));
  };

  function nettoyerPresence(caseId) {
    const clients = presence.retirer(caseId, socket.id);
    if (!clients.length) return;
    const awareness = presence.awarenessDe(caseId);
    removeAwarenessStates(awareness, clients, 'serveur');
    const update = enBase64(encodeAwarenessUpdate(awareness, clients));
    socket.to(salle(caseId)).emit('report:awareness', { caseId, update });
  }

  function quitterDossier(caseId) {
    if (!abonnements.delete(caseId)) return;
    awaitingRejoin.delete(caseId);
    nettoyerPresence(caseId);
    const dernier = registre.subscriberCount(caseId) <= 1;
    registre.releaseDoc(pool, caseId).catch(() => {});
    if (dernier) {
      presence.detruire(caseId);
      tailles.delete(caseId);
    }
  }

  socket.on('report:join', async (payload) => {
    const { v } = payload || {};
    const caseId = normaliser((payload || {}).caseId);
    if (v !== PROTOCOLE_RAPPORT) { socket.emit('report:obsolete', { caseId }); return; }
    if (!(await guard(caseId))) return;
    socket.join(salle(caseId));
    if (!(await guard(caseId))) {
      if (retirer) await retirer(caseId);
      else socket.leave(salle(caseId));
      return;
    }
    let doc;
    try {
      if (abonnements.has(caseId)) {
        doc = await registre.getDoc(pool, caseId);
      } else {
        doc = await registre.acquireDoc(pool, caseId);
        const valide = socket.connected && dansLaSalle(caseId) && (await guard(caseId));
        if (!valide || abonnements.has(caseId)) {
          registre.releaseDoc(pool, caseId).catch(() => {});
          if (!valide) {
            if (retirer) await retirer(caseId);
            else socket.leave(salle(caseId));
            return;
          }
        } else {
          abonnements.add(caseId);
        }
      }
    } catch (err) {
      if (logger) logger.warn('[report] join failed', { caseId, err: err?.message });
      socket.emit('report:error', err && err.code === 'historique_indisponible' ? { caseId, code: 'historique' } : { caseId });
      return;
    }
    await updateQueue.settled(caseId);
    if (!abonnements.has(caseId) || !dansLaSalle(caseId)) return;
    try {
      doc = await registre.getDoc(pool, caseId);
    } catch (err) {
      if (logger) logger.warn('[report] state failed', { caseId, err: err?.message });
      socket.emit('report:error', { caseId });
      return;
    }
    if (!abonnements.has(caseId) || !dansLaSalle(caseId)) return;
    awaitingRejoin.delete(caseId);
    socket.emit('report:state', {
      caseId,
      update: enBase64(registre.encodeState(doc)),
      awareness: etatAwareness(caseId),
    });
  });

  socket.on('report:update', async (payload) => {
    const { update } = payload || {};
    const caseId = normaliser((payload || {}).caseId);
    if (!caseId || typeof update !== 'string') return;
    if (!abonnements.has(caseId) || !dansLaSalle(caseId)) return;
    // Later updates depend on the dropped one, so they are ignored until the client joins again.
    if (awaitingRejoin.has(caseId)) return;
    if (!debitAutorise(update.length)) { requireRejoin(caseId); return; }
    if (update.length > TAILLE_MAX_UPDATE) {
      socket.emit('report:error', { caseId, code: 'taille' });
      return;
    }
    if (!BASE64_RE.test(update)) return;
    const queued = updateQueue.run(caseId, String(user.id), (slot) => processUpdate(caseId, update, slot), {
      bytes: update.length,
      onExpire: () => {
        if (logger) logger.warn('[report] update expired', { caseId, userId: user.id });
        requireRejoin(caseId, true);
      },
    });
    if (!queued) { requireRejoin(caseId); return; }
    await queued;
  });

  function requireRejoin(caseId, discardQueued = false) {
    if (!abonnements.has(caseId)) return;
    awaitingRejoin.set(caseId, discardQueued);
    socket.emit('report:error', { caseId, code: 'debit' });
  }

  async function processUpdate(caseId, update, slot) {
    if (awaitingRejoin.get(caseId) || !abonnements.has(caseId) || !dansLaSalle(caseId)) return;
    if (!(await guard(caseId))) return;
    if (!abonnements.has(caseId) || !dansLaSalle(caseId)) return;
    try {
      const doc = await registre.getDoc(pool, caseId);
      if (!abonnements.has(caseId) || !dansLaSalle(caseId)) return;
      if (tailleDocument(caseId, doc) > TAILLE_MAX_DOCUMENT) {
        socket.emit('report:error', { caseId, code: 'taille' });
        return;
      }
      if (typeof registre.quotaDepasse === 'function' && await registre.quotaDepasse(pool, caseId)) {
        socket.emit('report:error', { caseId, code: 'quota' });
        if (typeof registre.tracerRefusEdition === 'function') {
          Promise.resolve(registre.tracerRefusEdition(pool, caseId, user?.id ?? null)).catch((err) => {
            if (logger) logger.warn('[report] quota refusal audit failed', { caseId, err: err?.message });
          });
        }
        return;
      }
      if (!abonnements.has(caseId) || !dansLaSalle(caseId)) return;
      const octets = new Uint8Array(Buffer.from(update, 'base64'));
      const meta = Y.parseUpdateMeta(octets);
      const ids = Array.from(meta.from.keys());
      if (ids.length > CLIENTS_MAX_PAR_UPDATE) {
        socket.emit('report:error', { caseId, code: 'update_refusee' });
        return;
      }
      let contexte;
      try {
        const revue = await contexteRevue(pool, caseId, user.id);
        contexte = { userId: String(user.id).toLowerCase(), suggestionSeule: revue.suggestionSeule === true, demandeurRevue: revue.demandeurRevue ?? null };
      } catch (errRevue) {
        if (slot.expired) return;
        if (logger) logger.warn('[report] review context failed', { caseId, err: errRevue?.message });
        socket.emit('report:error', { caseId, code: 'update_refusee' });
        return;
      }
      if (!abonnements.has(caseId) || !dansLaSalle(caseId)) return;
      if (slot.expired) return;
      const verdict = validerUpdateRapport(doc, octets, contexte);
      // After a crash, an editor can delete text that its author has not resent yet, so a few new attempts are allowed.
      const attempts = verdict.raison === 'unknown_deletion' ? (unknownDeletions.get(caseId) ?? 0) + 1 : 0;
      unknownDeletions.set(caseId, attempts);
      if (attempts > 0 && attempts <= UNKNOWN_DELETION_RETRIES) {
        requireRejoin(caseId);
        return;
      }
      if (!verdict.ok) {
        if (logger) logger.warn('[report] update refused', { caseId, userId: user.id, raison: verdict.raison });
        if (verdict.raison === 'suggestion') {
          if (reserverAuditSuggestion(caseId, user?.id ?? '')) {
            try {
              await appendAuditRow(pool, {
                userId: user?.id ?? null,
                action: 'report_suggestion_refusee',
                entityType: 'report',
                entityId: caseId,
                details: { case_id: caseId, suggestion_seule: contexte.suggestionSeule },
                ipAddress: null,
              });
            } catch (errAudit) {
              if (logger) logger.warn('[report] suggestion refusal audit failed', { caseId, err: errAudit?.message });
            }
          }
        }
        socket.emit('report:error', { caseId, code: 'update_refusee' });
        return;
      }
      if (verdict.mentions && verdict.mentions.length > 0) {
        let appartient;
        try {
          appartient = await lectureSeule(pool, DELAI_APPARTENANCE, (client) => mentionsResolution.appartenanceDossier(client, caseId, verdict.mentions));
        } catch (errAppartenance) {
          if (logger) logger.warn('[report] mention check failed', { caseId, err: errAppartenance?.message });
          if (socket.connected && abonnements.has(caseId) && dansLaSalle(caseId)) {
            socket.emit('report:error', { caseId, code: 'update_refusee' });
          }
          return;
        }
        if (!socket.connected || !abonnements.has(caseId) || !dansLaSalle(caseId)) return;
        if (!appartient) {
          if (logger) logger.warn('[report] mention refused', { caseId, userId: user.id });
          const maintenant = Date.now();
          if (dernierAuditMention === null || maintenant - dernierAuditMention >= intervalleAuditMentionsMs) {
            const details = { case_id: caseId, mentions: mentionsPourAudit(verdict.mentions) };
            if (refusSupprimes > 0) details.refus_supprimes = refusSupprimes;
            dernierAuditMention = maintenant;
            refusSupprimes = 0;
            try {
              await appendAuditRow(pool, {
                userId: user?.id ?? null,
                action: 'report_mention_refusee',
                entityType: 'report',
                entityId: caseId,
                details,
                ipAddress: null,
              });
            } catch (errAudit) {
              if (logger) logger.warn('[report] mention refusal audit failed', { caseId, err: errAudit?.message });
            }
          } else {
            refusSupprimes += 1;
          }
          if (!socket.connected || !abonnements.has(caseId) || !dansLaSalle(caseId)) return;
          socket.emit('report:error', { caseId, code: 'update_refusee' });
          return;
        }
      }
      if (verdict.images && verdict.images.length > 0) {
        let presentes;
        try {
          presentes = await lectureSeule(pool, DELAI_APPARTENANCE, (client) => reportImages.imagesDuDossier(client, caseId, verdict.images));
        } catch (errImages) {
          if (logger) logger.warn('[report] image check failed', { caseId, err: errImages?.message });
          if (socket.connected && abonnements.has(caseId) && dansLaSalle(caseId)) {
            socket.emit('report:error', { caseId, code: 'update_refusee' });
          }
          return;
        }
        if (!socket.connected || !abonnements.has(caseId) || !dansLaSalle(caseId)) return;
        if (!verdict.images.every((sha) => presentes.has(sha))) {
          if (logger) logger.warn('[report] image reference refused', { caseId, userId: user.id });
          const maintenant = Date.now();
          if (dernierAuditImage === null || maintenant - dernierAuditImage >= intervalleAuditMentionsMs) {
            const details = { case_id: caseId, images: verdict.images.slice(0, IMAGES_AUDIT_MAX).map((sha) => sha.slice(0, 16)) };
            if (refusImagesSupprimes > 0) details.refus_supprimes = refusImagesSupprimes;
            dernierAuditImage = maintenant;
            refusImagesSupprimes = 0;
            try {
              await appendAuditRow(pool, {
                userId: user?.id ?? null,
                action: 'report_image_ref_refusee',
                entityType: 'report',
                entityId: caseId,
                details,
                ipAddress: null,
              });
            } catch (errAudit) {
              if (logger) logger.warn('[report] image refusal audit failed', { caseId, err: errAudit?.message });
            }
          } else {
            refusImagesSupprimes += 1;
          }
          if (!socket.connected || !abonnements.has(caseId) || !dansLaSalle(caseId)) return;
          socket.emit('report:error', { caseId, code: 'update_refusee' });
          return;
        }
      }
      if ((verdict.liens && verdict.liens.length > 0) || (verdict.poses && verdict.poses > 0)) {
        const liens = verdict.liens || [];
        const refuserLiens = async (motif) => {
          const maintenant = Date.now();
          if (dernierAuditLien === null || maintenant - dernierAuditLien >= intervalleAuditMentionsMs) {
            const details = { case_id: caseId, liens: liensPourAudit(liens), motif };
            if (refusLiensSupprimes > 0) details.refus_supprimes = refusLiensSupprimes;
            dernierAuditLien = maintenant;
            refusLiensSupprimes = 0;
            try {
              await appendAuditRow(pool, {
                userId: user?.id ?? null,
                action: 'report_lien_source_refuse',
                entityType: 'report',
                entityId: caseId,
                details,
                ipAddress: null,
              });
            } catch (errAudit) {
              if (logger) logger.warn('[report] source refusal audit failed', { caseId, err: errAudit?.message });
            }
          } else {
            refusLiensSupprimes += 1;
          }
          if (!socket.connected || !abonnements.has(caseId) || !dansLaSalle(caseId)) return;
          socket.emit('report:error', { caseId, code: 'update_refusee' });
        };
        if (verdict.poses > 0 && !reserverPosesSource(caseId, user.id, verdict.poses)) {
          if (logger) logger.warn('[report] source reference rate limited', { caseId, userId: user.id });
          await refuserLiens('debit');
          return;
        }
        if (liens.length > 0) {
          let sources;
          try {
            sources = await lectureSeule(pool, DELAI_APPARTENANCE, (client) => liensResolution.appartenanceDossier(client, caseId, liens));
          } catch (errSources) {
            if (logger) logger.warn('[report] source check failed', { caseId, err: errSources?.message });
            if (socket.connected && abonnements.has(caseId) && dansLaSalle(caseId)) {
              socket.emit('report:error', { caseId, code: 'update_refusee' });
            }
            return;
          }
          if (!socket.connected || !abonnements.has(caseId) || !dansLaSalle(caseId)) return;
          if (sources !== true) {
            if (logger) logger.warn('[report] source reference refused', { caseId, userId: user.id });
            await refuserLiens('appartenance');
            return;
          }
        }
      }
      const liaison = await reclamerClients(caseId, ids);
      if (liaison === 'quota') return;
      if (!liaison) {
        if (logger) logger.warn('[report] clientID refused', { caseId, userId: user.id });
        socket.emit('report:error', { caseId, code: 'update_refusee' });
        return;
      }
      if (!socket.connected || !abonnements.has(caseId) || !dansLaSalle(caseId)) return;
      const refuserBlocs = async (motif) => {
        const maintenant = Date.now();
        if (dernierAuditBloc === null || maintenant - dernierAuditBloc >= intervalleAuditMentionsMs) {
          const details = { case_id: caseId, blocs: blocsPourAudit(verdict.blocs || []), motif };
          if (refusBlocsSupprimes > 0) details.refus_supprimes = refusBlocsSupprimes;
          dernierAuditBloc = maintenant;
          refusBlocsSupprimes = 0;
          try {
            await appendAuditRow(pool, {
              userId: user?.id ?? null,
              action: 'report_bloc_source_refuse',
              entityType: 'report',
              entityId: caseId,
              details,
              ipAddress: null,
            });
          } catch (errAudit) {
            if (logger) logger.warn('[report] source block refusal audit failed', { caseId, err: errAudit?.message });
          }
        } else {
          refusBlocsSupprimes += 1;
        }
        if (!socket.connected || !abonnements.has(caseId) || !dansLaSalle(caseId)) return;
        socket.emit('report:error', { caseId, code: 'update_refusee' });
      };
      if (verdict.blocs && verdict.blocs.length > 0) {
        if (!reserverBlocsVerifies(caseId, user.id, verdict.blocs.length)) {
          if (logger) logger.warn('[report] source block rate limited', { caseId, userId: user.id });
          await refuserBlocs('debit');
          return;
        }
        let verdictBlocs;
        try {
          verdictBlocs = await lectureSeule(pool, DELAI_APPARTENANCE, (client) => blocsFige.verifierBlocs(client, caseId, verdict.blocs, { auteur: identiteActeur(user) }));
        } catch (errBlocs) {
          if (logger) logger.warn('[report] block check failed', { caseId, err: errBlocs?.message });
          if (socket.connected && abonnements.has(caseId) && dansLaSalle(caseId)) {
            socket.emit('report:error', { caseId, code: 'update_refusee' });
          }
          return;
        }
        if (!socket.connected || !abonnements.has(caseId) || !dansLaSalle(caseId)) return;
        if (!verdictBlocs || verdictBlocs.ok !== true) {
          if (logger) logger.warn('[report] source block refused', { caseId, userId: user.id });
          await refuserBlocs(verdictBlocs?.raison ?? 'verification');
          return;
        }
      }
      const refuserAnalyses = async (motif) => {
        const maintenant = Date.now();
        if (dernierAuditAnalyse === null || maintenant - dernierAuditAnalyse >= intervalleAuditMentionsMs) {
          const details = { case_id: caseId, analyses: analysesPourAudit(verdict.analyses || []), motif };
          if (refusAnalysesSupprimes > 0) details.refus_supprimes = refusAnalysesSupprimes;
          dernierAuditAnalyse = maintenant;
          refusAnalysesSupprimes = 0;
          try {
            await appendAuditRow(pool, {
              userId: user?.id ?? null,
              action: 'report_analyse_refusee',
              entityType: 'report',
              entityId: caseId,
              details,
              ipAddress: null,
            });
          } catch (errAudit) {
            if (logger) logger.warn('[report] analysis refusal audit failed', { caseId, err: errAudit?.message });
          }
        } else {
          refusAnalysesSupprimes += 1;
        }
        if (!socket.connected || !abonnements.has(caseId) || !dansLaSalle(caseId)) return;
        socket.emit('report:error', { caseId, code: 'update_refusee' });
      };
      if (verdict.analyses && verdict.analyses.length > 0) {
        if (!reserverBlocsVerifies(caseId, user.id, verdict.analyses.length)) {
          if (logger) logger.warn('[report] analysis rate limited', { caseId, userId: user.id });
          await refuserAnalyses('debit');
          return;
        }
        let verdictAnalyses;
        try {
          verdictAnalyses = await lectureSeule(pool, DELAI_APPARTENANCE, (client) => analysesService.verifierAnalyses(client, caseId, verdict.analyses));
        } catch (errAnalyses) {
          if (logger) logger.warn('[report] analysis check failed', { caseId, err: errAnalyses?.message });
          if (socket.connected && abonnements.has(caseId) && dansLaSalle(caseId)) {
            socket.emit('report:error', { caseId, code: 'update_refusee' });
          }
          return;
        }
        if (!socket.connected || !abonnements.has(caseId) || !dansLaSalle(caseId)) return;
        if (!verdictAnalyses || verdictAnalyses.ok !== true) {
          if (logger) logger.warn('[report] analysis refused', { caseId, userId: user.id });
          await refuserAnalyses(verdictAnalyses?.raison ?? 'verification');
          return;
        }
      }
      if (verdict.exceptions && verdict.exceptions.length > 0) {
        const poses = verdict.exceptions.filter((e) => e.op === 'pose').length;
        if (poses > 0 && !reserverOperationsException(caseId, user.id, poses)) {
          if (logger) logger.warn('[report] neutralisation exception rate limited', { caseId, userId: user.id });
          const maintenant = Date.now();
          if (dernierAuditException === null || maintenant - dernierAuditException >= intervalleAuditMentionsMs) {
            const details = { case_id: caseId, operations: verdict.exceptions.length };
            if (refusExceptionsSupprimes > 0) details.refus_supprimes = refusExceptionsSupprimes;
            dernierAuditException = maintenant;
            refusExceptionsSupprimes = 0;
            try {
              await appendAuditRow(pool, {
                userId: user?.id ?? null,
                action: 'report_neutralisation_exception_refusee',
                entityType: 'report',
                entityId: caseId,
                details,
                ipAddress: null,
              });
            } catch (errAudit) {
              if (logger) logger.warn('[report] neutralisation exception refusal audit failed', { caseId, err: errAudit?.message });
            }
          } else {
            refusExceptionsSupprimes += 1;
          }
          if (!socket.connected || !abonnements.has(caseId) || !dansLaSalle(caseId)) return;
          socket.emit('report:error', { caseId, code: 'update_refusee' });
          return;
        }
        if (slot.expired) return;
        for (const ligne of exceptionsPourAudit(verdict.exceptions)) {
          try {
            await appendAuditRow(pool, {
              userId: user?.id ?? null,
              action: 'report_neutralisation_exception',
              entityType: 'report',
              entityId: caseId,
              details: { case_id: caseId, section: ligne.section, operations: ligne.operations, total: ligne.total },
              ipAddress: null,
            });
          } catch (errAudit) {
            if (logger) logger.warn('[report] neutralisation exception audit failed', { caseId, err: errAudit?.message });
            if (socket.connected && abonnements.has(caseId) && dansLaSalle(caseId)) {
              socket.emit('report:error', { caseId, code: 'update_refusee' });
            }
            return;
          }
        }
        if (!socket.connected || !abonnements.has(caseId) || !dansLaSalle(caseId)) return;
      }
      const nouveauxBlocs = !!(verdict.blocs && verdict.blocs.length > 0);
      const nouvellesAnalyses = !!(verdict.analyses && verdict.analyses.length > 0);
      if (nouveauxBlocs || nouvellesAnalyses || verdict.blocsTouches === true) {
        if (!blocsFusionnesValides(doc, octets, nouveauxBlocs || nouvellesAnalyses)) {
          if (logger) logger.warn('[report] merged source block refused', { caseId, userId: user.id });
          if (!nouveauxBlocs && nouvellesAnalyses) await refuserAnalyses('fusion');
          else await refuserBlocs('fusion');
          return;
        }
      }
      if (slot.expired) return;
      if (nouveauxBlocs) {
        const maintenantAjout = Date.now();
        if (dernierAuditAjoutBloc === null || maintenantAjout - dernierAuditAjoutBloc >= intervalleAuditMentionsMs) {
          const details = { case_id: caseId, blocs: blocsAjoutesPourAudit(verdict.blocs) };
          if (verdict.blocs.length > AJOUTS_AUDIT_MAX) details.total = verdict.blocs.length;
          if (ajoutsBlocsSupprimes > 0) details.ajouts_supprimes = ajoutsBlocsSupprimes;
          dernierAuditAjoutBloc = maintenantAjout;
          ajoutsBlocsSupprimes = 0;
          try {
            await appendAuditRow(pool, {
              userId: user?.id ?? null,
              action: 'report_bloc_source_ajoute',
              entityType: 'report',
              entityId: caseId,
              details,
              ipAddress: null,
            });
          } catch (errAudit) {
            if (logger) logger.warn('[report] source block audit failed', { caseId, err: errAudit?.message });
          }
        } else {
          ajoutsBlocsSupprimes += 1;
        }
        if (!socket.connected || !abonnements.has(caseId) || !dansLaSalle(caseId)) return;
      }
      if (nouvellesAnalyses) {
        const maintenantAjout = Date.now();
        if (dernierAuditAjoutAnalyse === null || maintenantAjout - dernierAuditAjoutAnalyse >= intervalleAuditMentionsMs) {
          const details = { case_id: caseId, analyses: analysesAjoutesPourAudit(verdict.analyses) };
          if (verdict.analyses.length > AJOUTS_AUDIT_MAX) details.total = verdict.analyses.length;
          if (ajoutsAnalysesSupprimes > 0) details.ajouts_supprimes = ajoutsAnalysesSupprimes;
          dernierAuditAjoutAnalyse = maintenantAjout;
          ajoutsAnalysesSupprimes = 0;
          try {
            await appendAuditRow(pool, {
              userId: user?.id ?? null,
              action: 'report_analyse_ajoutee',
              entityType: 'report',
              entityId: caseId,
              details,
              ipAddress: null,
            });
          } catch (errAudit) {
            if (logger) logger.warn('[report] analysis audit failed', { caseId, err: errAudit?.message });
          }
        } else {
          ajoutsAnalysesSupprimes += 1;
        }
        if (!socket.connected || !abonnements.has(caseId) || !dansLaSalle(caseId)) return;
      }
      if (slot.expired) return;
      if (!registre.appliquerUpdateAudite(pool, caseId, octets, { userId: user?.id ?? null })) return;
      for (const id of ids) {
        if ((meta.to.get(id) ?? 0) > (meta.from.get(id) ?? 0)) {
          nonConfirmees.delete(id);
          oublierNonConfirmee(caseId, user.id, id);
        }
      }
    } catch (err) {
      if (slot.expired) return;
      if (logger) logger.warn('[report] rejected update', { caseId, err: err?.message });
      if (socket.connected && abonnements.has(caseId) && dansLaSalle(caseId)) socket.emit('report:error', { caseId, code: 'update_refusee' });
      return;
    }
    socket.to(salle(caseId)).emit('report:update', { caseId, update });
  }

  socket.on('report:awareness', async (payload) => {
    const { update } = payload || {};
    const caseId = normaliser((payload || {}).caseId);
    if (!caseId || typeof update !== 'string' || update.length > TAILLE_MAX_AWARENESS || !BASE64_RE.test(update)) return;
    if (!abonnements.has(caseId) || !dansLaSalle(caseId)) return;
    if (!limite()) return;
    try {
      const message = decoderAwareness(update);
      if (!message) return;
      const { clientId, clock, etat } = message;
      const deja = presence.clientsDe(socket.id, caseId);
      if (deja.length && !deja.includes(clientId)) return;
      if ((await reclamerClients(caseId, [clientId])) !== true) return;
      if (!socket.connected || !abonnements.has(caseId) || !dansLaSalle(caseId)) return;
      if (!presence.lier(caseId, clientId, socket.id, user.id)) return;
      let propre = null;
      if (etat !== null) {
        if (typeof etat !== 'object' || Array.isArray(etat)) return;
        propre = {
          user: { id: user.id, nom: user.full_name || user.username, teinte: teinte(user.id) },
        };
        if (etat.cursor !== undefined) propre.cursor = etat.cursor === null || curseurValide(etat.cursor) ? etat.cursor : null;
        if (typeof etat.section === 'string' && CLES_SECTION.has(etat.section)) propre.section = etat.section;
      }
      const awareness = presence.awarenessDe(caseId);
      const touches = [];
      const surMiseAJour = ({ added, updated, removed }) => { touches.push(...added, ...updated, ...removed); };
      awareness.on('update', surMiseAJour);
      try {
        applyAwarenessUpdate(awareness, encoderAwareness(clientId, clock, propre), socket.id);
      } finally {
        awareness.off('update', surMiseAJour);
      }
      if (!touches.length) return;
      const sortie = { caseId, update: enBase64(encodeAwarenessUpdate(awareness, [clientId])) };
      socket.emit('report:awareness', sortie);
      socket.to(salle(caseId)).emit('report:awareness', sortie);
    } catch (err) {
      if (logger) logger.warn('[report] rejected awareness', { caseId, err: err?.message });
    }
  });

  return {
    quitter(caseId) {
      quitterDossier(caseId);
    },
    fermer() {
      if (retirerEcouteurJournal) retirerEcouteurJournal();
      if (retirerEcouteurQuota) retirerEcouteurQuota();
      retirerEcouteurRevue();
      retirerEcouteurCommentaires();
      for (const caseId of Array.from(abonnements)) quitterDossier(caseId);
    },
  };
}

module.exports = { brancherRapport, updateQueue, reinitialiserLimiteBlocs, reinitialiserLimiteExceptions, reinitialiserLimiteLiens, reinitialiserLimiteSuggestion, reinitialiserLiaisonsNonConfirmees, reglerFenetreNonConfirmees, reglerIntervalleAuditMentions };
