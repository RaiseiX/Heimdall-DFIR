import { Awareness, applyAwarenessUpdate, removeAwarenessStates } from 'y-protocols/awareness';
import * as Y from 'yjs';
import * as encoding from 'lib0/encoding';
import * as decoding from 'lib0/decoding';
import { toB64, fromB64 } from './base64';

const INTERVALLE_MS = 100;
const CHAMP_MAX = 120;

export function creerAwarenessRapport(doc) {
  return new Awareness(doc);
}

function encoderEtat(clientID, clock, etat) {
  const enc = encoding.createEncoder();
  encoding.writeVarUint(enc, 1);
  encoding.writeVarUint(enc, clientID);
  encoding.writeVarUint(enc, clock);
  encoding.writeVarString(enc, JSON.stringify(etat));
  return encoding.toUint8Array(enc);
}

function positionValide(json) {
  if (!json || typeof json !== 'object' || Array.isArray(json)) return false;
  try {
    const rel = Y.createRelativePositionFromJSON(json);
    if (rel.item === null && rel.type === null && typeof rel.tname !== 'string') return false;
    return rel.tname === null || typeof rel.tname === 'string';
  } catch {
    return false;
  }
}

function curseurValide(cursor) {
  if (cursor === null || cursor === undefined) return true;
  return typeof cursor === 'object' && positionValide(cursor.anchor) && positionValide(cursor.head);
}

function champValide(champ) {
  return champ === null || (typeof champ === 'string' && champ.length <= CHAMP_MAX);
}

function assainirMiseAJour(u8, avecChamp) {
  const dec = decoding.createDecoder(u8);
  const enc = encoding.createEncoder();
  const nombre = decoding.readVarUint(dec);
  encoding.writeVarUint(enc, nombre);
  for (let i = 0; i < nombre; i += 1) {
    const clientID = decoding.readVarUint(dec);
    const clock = decoding.readVarUint(dec);
    const etat = JSON.parse(decoding.readVarString(dec));
    if (etat && typeof etat === 'object' && 'cursor' in etat && !curseurValide(etat.cursor)) delete etat.cursor;
    if (avecChamp && etat && typeof etat === 'object' && 'champ' in etat && !champValide(etat.champ)) delete etat.champ;
    encoding.writeVarUint(enc, clientID);
    encoding.writeVarUint(enc, clock);
    encoding.writeVarString(enc, JSON.stringify(etat));
  }
  return encoding.toUint8Array(enc);
}

export function appliquerAwarenessDistante(awareness, b64, { champ = false } = {}) {
  try {
    applyAwarenessUpdate(awareness, assainirMiseAJour(fromB64(b64), champ), 'distant');
    return true;
  } catch {
    return false;
  }
}

function etatPublic(awareness, avecChamp) {
  const etat = awareness.getLocalState();
  if (!etat) return null;
  const sortie = {};
  if (avecChamp) {
    if (champValide(etat.champ)) sortie.champ = etat.champ;
    return sortie;
  }
  if (etat.cursor !== undefined) sortie.cursor = etat.cursor;
  if (etat.section !== undefined) sortie.section = etat.section;
  return sortie;
}

export function brancherAwareness(socket, caseId, awareness, { canal = 'report:awareness', idCle = 'caseId', champ = false } = {}) {
  const clientID = awareness.doc.clientID;
  let dernierEnvoi = -Infinity;
  let minuteur = null;
  let actif = true;

  const envoyer = (etat) => {
    const meta = awareness.meta.get(clientID);
    const clock = meta ? meta.clock : 0;
    socket.emit(canal, { [idCle]: caseId, update: toB64(encoderEtat(clientID, clock, etat)) });
    dernierEnvoi = Date.now();
  };

  const vider = () => {
    minuteur = null;
    if (!actif) return;
    envoyer(etatPublic(awareness, champ));
  };

  const planifier = () => {
    if (!actif || minuteur !== null) return;
    const attente = INTERVALLE_MS - (Date.now() - dernierEnvoi);
    if (attente <= 0) {
      envoyer(etatPublic(awareness, champ));
      return;
    }
    minuteur = setTimeout(vider, attente);
  };

  const onLocal = ({ added, updated, removed }, origin) => {
    if (origin === 'distant') return;
    if (![...added, ...updated, ...removed].includes(clientID)) return;
    if (!awareness.getLocalState()) return;
    planifier();
  };

  const onRemote = (msg) => {
    if (!actif || msg?.[idCle] !== caseId || typeof msg.update !== 'string') return;
    appliquerAwarenessDistante(awareness, msg.update, { champ });
  };

  const nettoyer = () => {
    actif = false;
    if (minuteur !== null) {
      clearTimeout(minuteur);
      minuteur = null;
    }
    awareness.off('update', onLocal);
    socket.off(canal, onRemote);
  };

  awareness.on('update', onLocal);
  socket.on(canal, onRemote);

  return {
    renvoyer() {
      if (actif && awareness.getLocalState()) planifier();
    },
    arreter() {
      if (!actif) return;
      nettoyer();
      const autres = [...awareness.getStates().keys()].filter((id) => id !== clientID);
      if (autres.length) removeAwarenessStates(awareness, autres, 'distant');
      removeAwarenessStates(awareness, [clientID], 'local');
    },
    destroy() {
      if (!actif) return;
      const avait = !!awareness.getLocalState();
      nettoyer();
      removeAwarenessStates(awareness, [clientID], 'local');
      if (avait) envoyer(null);
    },
  };
}
