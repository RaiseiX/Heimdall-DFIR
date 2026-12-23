'use strict';

const encoding = require('lib0/encoding');
const decoding = require('lib0/decoding');
const {
  applyAwarenessUpdate,
  encodeAwarenessUpdate,
  removeAwarenessStates,
} = require('y-protocols/awareness');
const { cleAutorisee } = require('../services/modeleCarte');
const { teinte } = require('./reportPresence');
const { createUpdateQueue } = require('./updateQueue');

const PROTOCOLE_MODELE = 1;
const UPDATE_CARACTERES_MAX = 131072;
const UPDATES_MAX_PAR_SECONDE = 20;
const OCTETS_MAX_PAR_SECONDE = 512 * 1024;
const AWARENESS_OCTETS_MAX = 8000;
const AWARENESS_MAX_PAR_SECONDE = 20;
const CHAMP_MAX = 120;
const ID_MAX = 2147483647;
const REJOINDRE_PAR_SECONDE = 2;
const REJOINDRE_RAFALE = 3;
const updateQueue = createUpdateQueue();
const reglages = { intervalleDroitsMs: 15000 };
const BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/;

const salleModele = (id) => `modele:${id}`;
const enBase64 = (octets) => Buffer.from(octets).toString('base64');

function identifiant(brut) {
  if (!Number.isSafeInteger(brut) || brut < 1 || brut > ID_MAX) return null;
  return String(brut);
}

function decoderAwareness(update) {
  const decoder = decoding.createDecoder(new Uint8Array(Buffer.from(update, 'base64')));
  const nombre = decoding.readVarUint(decoder);
  if (nombre !== 1) return null;
  const clientId = decoding.readVarUint(decoder);
  const clock = decoding.readVarUint(decoder);
  const etat = JSON.parse(decoding.readVarString(decoder));
  if (decoding.hasContent(decoder)) return null;
  return { clientId, clock, etat };
}

function encoderAwareness(clientId, clock, etat) {
  const encoder = encoding.createEncoder();
  encoding.writeVarUint(encoder, 1);
  encoding.writeVarUint(encoder, clientId);
  encoding.writeVarUint(encoder, clock);
  encoding.writeVarString(encoder, JSON.stringify(etat));
  return encoding.toUint8Array(encoder);
}

function brancherModele({ socket, io, pool, collab, droits, presence, user, logger = null }) {
  const abonnements = new Set();
  const awaitingRejoin = new Map();
  const seau = { instant: Date.now(), jetons: UPDATES_MAX_PAR_SECONDE, octets: OCTETS_MAX_PAR_SECONDE };
  let fenetreAwareness = { debut: 0, compte: 0 };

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

  const limiteAwareness = () => {
    const maintenant = Date.now();
    if (maintenant - fenetreAwareness.debut >= 1000) fenetreAwareness = { debut: maintenant, compte: 0 };
    fenetreAwareness.compte += 1;
    return fenetreAwareness.compte <= AWARENESS_MAX_PAR_SECONDE;
  };

  const seauSalle = { instant: Date.now(), jetons: REJOINDRE_RAFALE };

  const salleAutorisee = () => {
    const maintenant = Date.now();
    const ecoule = Math.max(0, maintenant - seauSalle.instant) / 1000;
    seauSalle.instant = maintenant;
    seauSalle.jetons = Math.min(REJOINDRE_RAFALE, seauSalle.jetons + ecoule * REJOINDRE_PAR_SECONDE);
    if (seauSalle.jetons < 1) return false;
    seauSalle.jetons -= 1;
    return true;
  };

  const dansLaSalle = (id) => socket.rooms.has(salleModele(id));
  const actif = (id) => abonnements.has(id) && dansLaSalle(id) && socket.connected;
  const erreur = (templateId, code) => socket.emit('modele:erreur', { templateId, code });
  const nomAffiche = () => user.full_name || user.username;

  const etatAwareness = (id) => {
    const awareness = presence.awarenessDe(id);
    const clients = Array.from(awareness.getStates().keys());
    return enBase64(encodeAwarenessUpdate(awareness, clients));
  };

  const chargeEtat = (id, templateId, etat) => ({
    templateId,
    update: enBase64(etat.update),
    awareness: etatAwareness(id),
    numero: etat.numero,
    generation: etat.generation,
    contenuBase: etat.contenuBase,
    journal: etat.journal,
  });

  async function diffuserEtat(id, templateId) {
    const doc = await collab.registre.getDoc(pool, id);
    const etat = await collab.etatPourRejoindre(pool, id, doc);
    io.to(salleModele(id)).emit('modele:etat', chargeEtat(id, templateId, etat));
  }

  function nettoyerPresence(id, templateId) {
    const clients = presence.retirer(id, socket.id);
    if (!clients.length) return;
    const awareness = presence.awarenessDe(id);
    removeAwarenessStates(awareness, clients, 'serveur');
    socket.to(salleModele(id)).emit('modele:awareness', { templateId, update: enBase64(encodeAwarenessUpdate(awareness, clients)) });
  }

  let minuterie = null;
  let verification = false;

  function arreterVerification() {
    if (minuterie) clearInterval(minuterie);
    minuterie = null;
  }

  async function reverifierDroits() {
    if (verification) return;
    verification = true;
    try {
      await Promise.all(Array.from(abonnements, async (id) => {
        const templateId = Number(id);
        const d = await lireDroits(id, templateId);
        if (d === null || !abonnements.has(id)) return;
        if (!d.existe) { erreur(templateId, 'indisponible'); quitter(id); return; }
        if (!d.edition) { erreur(templateId, 'lecture_seule'); quitter(id); }
      }));
    } finally {
      verification = false;
    }
  }

  function demarrerVerification() {
    if (minuterie) return;
    minuterie = setInterval(() => { reverifierDroits().catch(() => {}); }, reglages.intervalleDroitsMs);
    if (typeof minuterie.unref === 'function') minuterie.unref();
  }

  function requireRejoin(id, templateId, discardQueued = false) {
    if (abonnements.has(id)) awaitingRejoin.set(id, discardQueued);
    erreur(templateId, 'debit');
  }

  function quitter(id) {
    awaitingRejoin.delete(id);
    if (!abonnements.delete(id)) {
      socket.leave(salleModele(id));
      return;
    }
    if (abonnements.size === 0) arreterVerification();
    const templateId = Number(id);
    socket.leave(salleModele(id));
    nettoyerPresence(id, templateId);
    const dernier = collab.registre.subscriberCount(id) <= 1;
    collab.registre.releaseDoc(pool, id).catch(() => {});
    if (dernier) presence.detruire(id);
  }

  async function lireDroits(id, templateId) {
    try {
      return await droits.lire(user.id, templateId);
    } catch (err) {
      if (logger) logger.warn('[modele] rights lookup failed', { id, err: err?.message });
      return null;
    }
  }

  async function exiger(id, templateId) {
    const d = await lireDroits(id, templateId);
    if (d === null) { erreur(templateId, 'indisponible'); return false; }
    if (!d.existe) { erreur(templateId, 'indisponible'); if (abonnements.has(id)) quitter(id); return false; }
    if (!d.edition) {
      erreur(templateId, 'lecture_seule');
      quitter(id);
      return false;
    }
    return true;
  }

  socket.on('modele:rejoindre', async (payload) => {
    const brut = payload && payload.templateId;
    const id = identifiant(brut);
    if (!id) return;
    const templateId = brut;
    if (!salleAutorisee()) { erreur(templateId, 'debit'); return; }
    if ((payload || {}).v !== PROTOCOLE_MODELE) { erreur(templateId, 'obsolete'); return; }
    const d = await lireDroits(id, templateId);
    if (d === null || !d.existe) { erreur(templateId, 'indisponible'); return; }
    if (!d.edition) { erreur(templateId, 'lecture_seule'); return; }
    let doc;
    try {
      if (abonnements.has(id)) {
        doc = await collab.registre.getDoc(pool, id);
      } else {
        if (collab.admission(id) === 'plein') { erreur(templateId, 'plein'); return; }
        doc = await collab.registre.acquireDoc(pool, id);
        socket.join(salleModele(id));
        const encore = socket.connected ? await lireDroits(id, templateId) : null;
        if (!encore || !encore.existe || !encore.edition || abonnements.has(id)) {
          collab.registre.releaseDoc(pool, id).catch(() => {});
          socket.leave(salleModele(id));
          if (encore && encore.existe && !encore.edition) erreur(templateId, 'lecture_seule');
          else if (!encore) erreur(templateId, 'indisponible');
          return;
        }
        abonnements.add(id);
        demarrerVerification();
      }
    } catch (err) {
      if (logger) logger.warn('[modele] join failed', { id, err: err?.message });
      erreur(templateId, 'indisponible');
      return;
    }
    try {
      await updateQueue.settled(id);
      if (!actif(id)) return;
      doc = await collab.registre.getDoc(pool, id);
      const etat = await collab.etatPourRejoindre(pool, id, doc);
      if (!actif(id)) return;
      awaitingRejoin.delete(id);
      socket.emit('modele:etat', chargeEtat(id, templateId, etat));
    } catch (err) {
      if (logger) logger.warn('[modele] state failed', { id, err: err?.message });
      erreur(templateId, 'indisponible');
    }
  });

  socket.on('modele:quitter', (payload) => {
    const brut = payload && payload.templateId;
    const id = identifiant(brut);
    if (!id) return;
    if (!salleAutorisee()) { erreur(brut, 'debit'); return; }
    quitter(id);
  });

  socket.on('modele:update', async (payload, ack) => {
    const repondre = (ok) => { if (typeof ack === 'function') ack({ ok }); };
    const brut = payload && payload.templateId;
    const id = identifiant(brut);
    const update = payload && payload.update;
    if (!id || typeof update !== 'string') { repondre(false); return; }
    if (!actif(id)) { repondre(false); return; }
    // Later updates depend on the dropped one, so they are ignored until the client joins again.
    if (awaitingRejoin.has(id)) { repondre(false); return; }
    if (!debitAutorise(update.length)) { requireRejoin(id, brut); repondre(false); return; }
    if (update.length > UPDATE_CARACTERES_MAX || !BASE64_RE.test(update)) { erreur(brut, 'update_refusee'); repondre(false); return; }
    const queued = updateQueue.run(id, String(user.id), (slot) => processUpdate({ id, brut, update, repondre }, slot), {
      bytes: update.length,
      onExpire: () => {
        if (logger) logger.warn('[modele] update expired', { id, userId: user.id });
        requireRejoin(id, brut, true);
        repondre(false);
      },
    });
    if (!queued) { requireRejoin(id, brut); repondre(false); return; }
    await queued;
  });

  async function processUpdate({ id, brut, update, repondre }, slot) {
    try {
      if (awaitingRejoin.get(id) || !actif(id)) { repondre(false); return; }
      if (!(await exiger(id, brut))) { repondre(false); return; }
      if (!actif(id)) { repondre(false); return; }
      const octets = new Uint8Array(Buffer.from(update, 'base64'));
      const verdict = await collab.traiterUpdate(pool, id, octets, user.id, () => slot.expired);
      if (slot.expired) return;
      if (!verdict.ok) {
        if (verdict.compacte) await diffuserEtat(id, brut);
        if (verdict.raison === 'compacte') {
          repondre(false);
          return;
        }
        if (verdict.raison === 'taille') erreur(brut, 'taille');
        else if (verdict.raison === 'indisponible') erreur(brut, 'indisponible');
        else {
          if (logger) logger.warn('[modele] update refused', { id, userId: user.id, raison: verdict.raison });
          erreur(brut, 'update_refusee');
        }
        repondre(false);
        return;
      }
      socket.to(salleModele(id)).emit('modele:update', { templateId: brut, update: enBase64(octets) });
      if (verdict.journal.length > 0) {
        io.to(salleModele(id)).emit('modele:journal', {
          templateId: brut,
          entrees: verdict.journal.map((e) => ({ userId: e.u, nom: nomAffiche(), cle: e.c, at: e.t })),
        });
      }
      repondre(true);
    } catch (err) {
      if (slot.expired) return;
      if (logger) logger.warn('[modele] rejected update', { id, err: err?.message });
      erreur(brut, 'indisponible');
      repondre(false);
    }
  }

  socket.on('modele:awareness', async (payload) => {
    const brut = payload && payload.templateId;
    const id = identifiant(brut);
    const update = payload && payload.update;
    if (!id || typeof update !== 'string' || update.length > AWARENESS_OCTETS_MAX || !BASE64_RE.test(update)) return;
    if (!actif(id)) return;
    if (!limiteAwareness()) return;
    try {
      const message = decoderAwareness(update);
      if (!message) return;
      const { clientId, clock, etat } = message;
      const deja = presence.clientsDe(socket.id, id);
      if (deja.length && !deja.includes(clientId)) return;
      if (!(await exiger(id, brut))) return;
      if (!actif(id)) return;
      if (!presence.lier(id, clientId, socket.id, user.id)) return;
      let propre = null;
      if (etat !== null) {
        if (typeof etat !== 'object' || Array.isArray(etat)) return;
        propre = { user: { id: user.id, nom: nomAffiche(), teinte: teinte(user.id) }, champ: null };
        if (typeof etat.champ === 'string' && etat.champ.length <= CHAMP_MAX && cleAutorisee(etat.champ)) propre.champ = etat.champ;
      }
      const awareness = presence.awarenessDe(id);
      const touches = [];
      const surMiseAJour = ({ added, updated, removed }) => { touches.push(...added, ...updated, ...removed); };
      awareness.on('update', surMiseAJour);
      try {
        applyAwarenessUpdate(awareness, encoderAwareness(clientId, clock, propre), socket.id);
      } finally {
        awareness.off('update', surMiseAJour);
      }
      if (!touches.length) return;
      const sortie = { templateId: brut, update: enBase64(encodeAwarenessUpdate(awareness, [clientId])) };
      socket.emit('modele:awareness', sortie);
      socket.to(salleModele(id)).emit('modele:awareness', sortie);
    } catch (err) {
      if (logger) logger.warn('[modele] rejected awareness', { id, err: err?.message });
    }
  });

  return {
    quitter,
    fermer() {
      arreterVerification();
      for (const id of Array.from(abonnements)) quitter(id);
    },
  };
}

module.exports = { reglages, brancherModele, salleModele, PROTOCOLE_MODELE };
