import * as Y from 'yjs';
import { creerAwarenessRapport, brancherAwareness, appliquerAwarenessDistante } from './reportAwareness';
import { toB64, fromB64 } from './base64';

export const PROTOCOLE_RAPPORT = 4;
const DELAI_REJOIN_MS = 1000;
const JOIN_TIMEOUT_MS = 25000;

export function createCollabProvider(socket, caseId, doc, canal, { onState } = {}) {
  const onLocalUpdate = (update, origin) => {
    if (origin === 'remote') return;
    socket.emit(`${canal}:update`, { caseId, update: toB64(update) });
  };
  const onStateMsg = (msg) => {
    if (msg?.caseId !== caseId) return;
    Y.applyUpdate(doc, fromB64(msg.update), 'remote');
    if (onState) onState();
  };
  const onRemoteUpdate = (msg) => {
    if (msg?.caseId !== caseId) return;
    Y.applyUpdate(doc, fromB64(msg.update), 'remote');
  };

  const onConnect = () => socket.emit(`${canal}:join`, { caseId });
  let detached = false;
  const detach = () => {
    if (detached) return;
    detached = true;
    doc.off('update', onLocalUpdate);
    socket.off(`${canal}:state`, onStateMsg);
    socket.off(`${canal}:update`, onRemoteUpdate);
    socket.off('connect', onConnect);
    socket.off('case:access:revoked', onAccessRevoked);
  };
  const onAccessRevoked = (msg) => {
    if (String(msg?.case_id || '').toLowerCase() !== String(caseId).toLowerCase()) return;
    detach();
  };

  doc.on('update', onLocalUpdate);
  socket.on(`${canal}:state`, onStateMsg);
  socket.on(`${canal}:update`, onRemoteUpdate);
  socket.emit(`${canal}:join`, { caseId });
  socket.on('connect', onConnect);
  socket.on('case:access:revoked', onAccessRevoked);

  return { destroy: detach };
}

export function createReportCollabProvider(socket, caseId, doc, { onState, onObsolete, onError, onHistorique, onVersion, onRestauration } = {}) {
  const awareness = creerAwarenessRapport(doc);
  const liaison = brancherAwareness(socket, caseId, awareness);
  const origine = { provider: 'report' };
  let detached = false;
  let minuterie = null;
  let synced = false;
  let joinTimer = null;
  const clientsPropres = new Set([doc.clientID]);

  const memeDossier = (msg) => msg?.caseId === caseId;

  const onLocalUpdate = (update, origin) => {
    if (origin === origine) return;
    clientsPropres.add(doc.clientID);
    // Unsent edits are resent in one piece once the server state arrives.
    if (!synced) return;
    socket.emit('report:update', { caseId, update: toB64(update) });
  };
  const renvoyerManquant = (etatServeur) => {
    const temp = new Y.Doc();
    try {
      Y.applyUpdate(temp, fromB64(etatServeur));
      const vecteurServeur = Y.decodeStateVector(Y.encodeStateVector(temp));
      const vecteurLocal = Y.decodeStateVector(Y.encodeStateVector(doc));
      const borne = new Map();
      for (const [client, horloge] of vecteurLocal) {
        borne.set(client, clientsPropres.has(client) ? (vecteurServeur.get(client) || 0) : horloge);
      }
      const manque = Y.encodeStateAsUpdate(doc, Y.encodeStateVector(borne));
      const contenu = Y.decodeUpdate(manque);
      if (contenu.structs.length > 0 || contenu.ds.clients.size > 0) {
        socket.emit('report:update', { caseId, update: toB64(manque) });
      }
    } finally {
      temp.destroy();
    }
  };
  const onStateMsg = (msg) => {
    if (!memeDossier(msg)) return;
    Y.applyUpdate(doc, fromB64(msg.update), origine);
    renvoyerManquant(msg.update);
    synced = true;
    clearTimeout(joinTimer);
    if (typeof msg.awareness === 'string') {
      appliquerAwarenessDistante(awareness, msg.awareness);
    }
    if (onState) onState();
  };
  const onRemoteUpdate = (msg) => {
    if (!memeDossier(msg)) return;
    Y.applyUpdate(doc, fromB64(msg.update), origine);
  };
  const onHistoriqueMsg = (msg) => {
    if (!memeDossier(msg)) return;
    if (onHistorique) onHistorique({ caseId: msg.caseId, seq: msg.seq });
  };
  const onVersionMsg = (msg) => {
    if (!memeDossier(msg)) return;
    if (onVersion) onVersion({ caseId: msg.caseId, version: msg.version });
  };
  const onRestaurationMsg = (msg) => {
    if (!memeDossier(msg)) return;
    if (onRestauration) onRestauration({ caseId: msg.caseId, par: msg.par, numero_source: msg.numero_source });
  };
  const join = () => {
    synced = false;
    clearTimeout(joinTimer);
    joinTimer = setTimeout(() => {
      if (detached || synced || socket.connected === false) return;
      join();
      if (onError) onError();
    }, JOIN_TIMEOUT_MS);
    socket.emit('report:join', { caseId, v: PROTOCOLE_RAPPORT });
  };
  const onConnect = () => {
    join();
    liaison.renvoyer();
  };

  const detach = ({ envoyerRetrait }) => {
    if (detached) return;
    detached = true;
    clearTimeout(joinTimer);
    if (minuterie) clearTimeout(minuterie);
    minuterie = null;
    doc.off('update', onLocalUpdate);
    socket.off('report:state', onStateMsg);
    socket.off('report:update', onRemoteUpdate);
    socket.off('report:historique', onHistoriqueMsg);
    socket.off('report:version', onVersionMsg);
    socket.off('report:restauration', onRestaurationMsg);
    socket.off('report:obsolete', onObsoleteMsg);
    socket.off('report:error', onErrorMsg);
    socket.off('connect', onConnect);
    socket.off('case:access:revoked', onAccessRevoked);
    if (envoyerRetrait) liaison.destroy();
    else liaison.arreter();
    awareness.destroy();
  };
  function onObsoleteMsg(msg) {
    if (!memeDossier(msg)) return;
    detach({ envoyerRetrait: false });
    if (onObsolete) onObsolete();
  }
  function scheduleRejoin() {
    if (minuterie) return;
    minuterie = setTimeout(() => {
      minuterie = null;
      if (!detached) join();
    }, DELAI_REJOIN_MS);
  }
  function onErrorMsg(msg) {
    if (!memeDossier(msg)) return;
    const code = msg?.code;
    if (code === 'debit') {
      synced = false;
      scheduleRejoin();
      return;
    }
    if (code === 'update_refusee' || code === 'taille' || code === 'quota') {
      detach({ envoyerRetrait: false });
      if (onError) onError(code);
      return;
    }
    if (code === 'historique') {
      if (onError) onError(code);
      return;
    }
    if (!synced) scheduleRejoin();
    if (onError) onError();
  }
  function onAccessRevoked(msg) {
    if (String(msg?.case_id || '').toLowerCase() !== String(caseId).toLowerCase()) return;
    detach({ envoyerRetrait: false });
  }

  doc.on('update', onLocalUpdate);
  socket.on('report:state', onStateMsg);
  socket.on('report:update', onRemoteUpdate);
  socket.on('report:historique', onHistoriqueMsg);
  socket.on('report:version', onVersionMsg);
  socket.on('report:restauration', onRestaurationMsg);
  socket.on('report:obsolete', onObsoleteMsg);
  socket.on('report:error', onErrorMsg);
  socket.on('connect', onConnect);
  socket.on('case:access:revoked', onAccessRevoked);
  join();

  return {
    awareness,
    rejoindre: () => { if (!detached) join(); },
    destroy: () => detach({ envoyerRetrait: true }),
  };
}
