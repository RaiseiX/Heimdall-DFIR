'use strict';

const Y = require('yjs');
const encoding = require('lib0/encoding');
const decoding = require('lib0/decoding');
const {
  applyAwarenessUpdate,
  encodeAwarenessUpdate,
  removeAwarenessStates,
} = require('y-protocols/awareness');
const { CLES_SECTIONS } = require('../services/reportDraftMigration');
const { validerUpdateRapport } = require('../services/reportUpdateValidator');
const { teinte } = require('./reportPresence');

const PROTOCOLE_RAPPORT = 2;
const TAILLE_MAX_UPDATE = 1_000_000;
const TAILLE_MAX_AWARENESS = 8_000;
const AWARENESS_MAX_PAR_SECONDE = 20;
const UPDATES_MAX_PAR_SECONDE = 30;
const OCTETS_MAX_PAR_SECONDE = 2_000_000;
const TAILLE_MAX_DOCUMENT = 10_000_000;
const INTERVALLE_MESURE_MS = 1000;
const TNAME_MAX = 64;
const CLES_POSITION = new Set(['type', 'tname', 'item', 'assoc']);
const CLES_SECTION = new Set(CLES_SECTIONS);
const BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/;

const normaliser = (id) => (typeof id === 'string' ? id.toLowerCase() : id);
const salle = (caseId) => `case:${caseId}`;
const enBase64 = (octets) => Buffer.from(octets).toString('base64');
const tailles = new Map();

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
      socket.emit('report:error', { caseId });
      return;
    }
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
    if (!debitAutorise(update.length)) {
      socket.emit('report:error', { caseId, code: 'debit' });
      return;
    }
    if (update.length > TAILLE_MAX_UPDATE || !BASE64_RE.test(update)) return;
    if (!(await guard(caseId))) return;
    if (!abonnements.has(caseId) || !dansLaSalle(caseId)) return;
    try {
      const doc = await registre.getDoc(pool, caseId);
      if (!abonnements.has(caseId) || !dansLaSalle(caseId)) return;
      if (tailleDocument(caseId, doc) > TAILLE_MAX_DOCUMENT) {
        socket.emit('report:error', { caseId, code: 'taille' });
        return;
      }
      const octets = new Uint8Array(Buffer.from(update, 'base64'));
      const meta = Y.parseUpdateMeta(octets);
      for (const clientId of meta.from.keys()) {
        const lien = presence.liaison(caseId, clientId);
        if (lien && lien.userId !== user.id) {
          if (logger) logger.warn('[report] clientID spoofed', { caseId, userId: user.id });
          return;
        }
      }
      const verdict = validerUpdateRapport(doc, octets);
      if (!verdict.ok) {
        if (logger) logger.warn('[report] update refused', { caseId, userId: user.id, raison: verdict.raison });
        socket.emit('report:error', { caseId, code: 'update_refusee' });
        return;
      }
      registre.applyRemoteUpdate(pool, caseId, octets, user?.id ?? null);
    } catch (err) {
      if (logger) logger.warn('[report] rejected update', { caseId, err: err?.message });
      return;
    }
    socket.to(salle(caseId)).emit('report:update', { caseId, update });
  });

  socket.on('report:awareness', (payload) => {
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
      for (const caseId of Array.from(abonnements)) quitterDossier(caseId);
    },
  };
}

module.exports = { brancherRapport };
