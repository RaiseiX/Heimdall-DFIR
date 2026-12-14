'use strict';

const Y = require('yjs');
const { Awareness } = require('y-protocols/awareness');

const NB_TEINTES = 8;

function teinte(userId) {
  const s = String(userId ?? '');
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  return h % NB_TEINTES;
}

function createPresenceRegistry() {
  const dossiers = new Map();

  function dossier(caseId) {
    let d = dossiers.get(caseId);
    if (!d) {
      const awareness = new Awareness(new Y.Doc());
      awareness.setLocalState(null);
      d = { awareness, liens: new Map(), durables: new Map() };
      dossiers.set(caseId, d);
    }
    return d;
  }

  return {
    awarenessDe(caseId) {
      return dossier(caseId).awareness;
    },
    lier(caseId, clientId, socketId, userId) {
      const { liens } = dossier(caseId);
      const existant = liens.get(clientId);
      if (existant) return existant.socketId === socketId;
      liens.set(clientId, { socketId, userId });
      return true;
    },
    liaisonsDurables(caseId) {
      return dossier(caseId).durables;
    },
    liaison(caseId, clientId) {
      const d = dossiers.get(caseId);
      return d ? d.liens.get(clientId) || null : null;
    },
    clientsDe(socketId, caseId) {
      const d = dossiers.get(caseId);
      if (!d) return [];
      const ids = [];
      for (const [clientId, lien] of d.liens) if (lien.socketId === socketId) ids.push(clientId);
      return ids;
    },
    retirer(caseId, socketId) {
      const d = dossiers.get(caseId);
      if (!d) return [];
      const ids = [];
      for (const [clientId, lien] of d.liens) {
        if (lien.socketId === socketId) { ids.push(clientId); d.liens.delete(clientId); }
      }
      return ids;
    },
    detruire(caseId) {
      const d = dossiers.get(caseId);
      if (!d) return;
      d.awareness.destroy();
      dossiers.delete(caseId);
    },
  };
}

module.exports = { createPresenceRegistry, teinte };
