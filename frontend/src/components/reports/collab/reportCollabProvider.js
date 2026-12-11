import * as Y from 'yjs';
import { creerAwarenessRapport, brancherAwareness, appliquerAwarenessDistante } from './reportAwareness';
import { toB64, fromB64 } from './base64';

export const PROTOCOLE_RAPPORT = 2;
const DELAI_REJOIN_MS = 1000;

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

export function createReportCollabProvider(socket, caseId, doc, { onState, onObsolete, onError } = {}) {
  const awareness = creerAwarenessRapport(doc);
  const liaison = brancherAwareness(socket, caseId, awareness);
  const origine = { provider: 'report' };
  let detached = false;
  let minuterie = null;

  const memeDossier = (msg) => msg?.caseId === caseId;

  const onLocalUpdate = (update, origin) => {
    if (origin === origine) return;
    socket.emit('report:update', { caseId, update: toB64(update) });
  };
  const renvoyerManquant = (etatServeur) => {
    const temp = new Y.Doc();
    try {
      Y.applyUpdate(temp, fromB64(etatServeur));
      const manque = Y.encodeStateAsUpdate(doc, Y.encodeStateVector(temp));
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
    if (typeof msg.awareness === 'string') {
      appliquerAwarenessDistante(awareness, msg.awareness);
    }
    if (onState) onState();
  };
  const onRemoteUpdate = (msg) => {
    if (!memeDossier(msg)) return;
    Y.applyUpdate(doc, fromB64(msg.update), origine);
  };
  const join = () => socket.emit('report:join', { caseId, v: PROTOCOLE_RAPPORT });
  const onConnect = () => {
    join();
    liaison.renvoyer();
  };

  const detach = ({ envoyerRetrait }) => {
    if (detached) return;
    detached = true;
    if (minuterie) clearTimeout(minuterie);
    minuterie = null;
    doc.off('update', onLocalUpdate);
    socket.off('report:state', onStateMsg);
    socket.off('report:update', onRemoteUpdate);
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
  function onErrorMsg(msg) {
    if (!memeDossier(msg)) return;
    const code = msg?.code;
    if (code === 'debit') {
      if (minuterie) return;
      minuterie = setTimeout(() => {
        minuterie = null;
        if (!detached) join();
      }, DELAI_REJOIN_MS);
      return;
    }
    if (code === 'update_refusee' || code === 'taille') {
      detach({ envoyerRetrait: false });
      if (onError) onError(code);
      return;
    }
    if (onError) onError();
  }
  function onAccessRevoked(msg) {
    if (String(msg?.case_id || '').toLowerCase() !== String(caseId).toLowerCase()) return;
    detach({ envoyerRetrait: false });
  }

  doc.on('update', onLocalUpdate);
  socket.on('report:state', onStateMsg);
  socket.on('report:update', onRemoteUpdate);
  socket.on('report:obsolete', onObsoleteMsg);
  socket.on('report:error', onErrorMsg);
  socket.on('connect', onConnect);
  socket.on('case:access:revoked', onAccessRevoked);
  join();

  return { awareness, destroy: () => detach({ envoyerRetrait: true }) };
}
