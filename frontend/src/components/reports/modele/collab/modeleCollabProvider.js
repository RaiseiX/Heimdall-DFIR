import * as Y from 'yjs';
import { removeAwarenessStates } from 'y-protocols/awareness';
import { creerAwarenessRapport, brancherAwareness, appliquerAwarenessDistante } from '../../collab/reportAwareness';
import { toB64, fromB64 } from '../../collab/base64';

export const PROTOCOLE_MODELE = 1;
const DELAI_REJOIN_MS = 1000;
const OPTIONS_AWARENESS = { canal: 'modele:awareness', idCle: 'templateId', champ: true };
const CODES_TERMINAUX = new Set(['lecture_seule', 'update_refusee', 'taille', 'plein', 'obsolete']);

export function createModeleCollabProvider(socket, templateId, { creerDoc = () => new Y.Doc(), onDoc, onState, onRevision, onJournal, onErreur, onConnexion } = {}) {
  const origineDistante = { provider: 'modele' };
  let doc = null;
  let awareness = null;
  let liaison = null;
  let generation = null;
  let connecte = false;
  let detache = false;
  let minuterie = null;
  let champCourant = null;
  let clientsPropres = new Set();
  let enAttente = 0;
  let lot = 0;
  let attentes = [];
  let refus = false;

  const liberer = (valeur) => {
    const prets = attentes;
    attentes = [];
    for (const fin of prets) fin(valeur);
  };

  const envoyer = (octets) => {
    const courant = lot;
    enAttente += 1;
    socket.emit('modele:update', { templateId, update: toB64(octets) }, (reponse) => {
      if (courant !== lot) return;
      enAttente = Math.max(0, enAttente - 1);
      if (reponse?.ok === false) refus = true;
      if (enAttente === 0) {
        liberer(!refus);
        refus = false;
      }
    });
  };

  const oublierEnvois = () => {
    lot += 1;
    enAttente = 0;
    refus = false;
    liberer(false);
  };

  const dumodele = (msg) => msg?.templateId === templateId;

  const signaler = (valeur) => {
    if (connecte === valeur) return;
    connecte = valeur;
    if (onConnexion) onConnexion(valeur);
  };

  const onLocalUpdate = (update, origin) => {
    if (origin === origineDistante || !connecte) return;
    clientsPropres.add(doc.clientID);
    envoyer(update);
  };

  const attacher = () => {
    doc = creerDoc();
    clientsPropres = new Set([doc.clientID]);
    awareness = creerAwarenessRapport(doc);
    liaison = brancherAwareness(socket, templateId, awareness, OPTIONS_AWARENESS);
    doc.on('update', onLocalUpdate);
    awareness.setLocalState({ champ: champCourant });
    if (onDoc) onDoc(doc, awareness);
  };

  const detacher = ({ envoyerRetrait }) => {
    if (!doc) return;
    doc.off('update', onLocalUpdate);
    if (envoyerRetrait) liaison.destroy();
    else liaison.arreter();
    awareness.destroy();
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
        envoyer(manque);
      }
    } finally {
      temp.destroy();
    }
  };

  const onEtat = (msg) => {
    if (!dumodele(msg) || detache || typeof msg.update !== 'string') return;
    if (generation !== null && msg.generation !== generation) {
      detacher({ envoyerRetrait: false });
      doc.destroy();
      attacher();
    }
    generation = msg.generation ?? null;
    Y.applyUpdate(doc, fromB64(msg.update), origineDistante);
    signaler(true);
    renvoyerManquant(msg.update);
    if (typeof msg.awareness === 'string') appliquerAwarenessDistante(awareness, msg.awareness, { champ: true });
    liaison.renvoyer();
    if (onState) onState(msg);
  };

  const onUpdateDistant = (msg) => {
    if (!dumodele(msg) || detache || typeof msg.update !== 'string') return;
    Y.applyUpdate(doc, fromB64(msg.update), origineDistante);
  };

  const onRevisionMsg = (msg) => {
    if (!dumodele(msg) || detache) return;
    if (onRevision) onRevision(msg);
  };

  const onJournalMsg = (msg) => {
    if (!dumodele(msg) || detache || !Array.isArray(msg.entrees)) return;
    if (onJournal) onJournal(msg.entrees);
  };

  const rejoindre = () => socket.emit('modele:rejoindre', { templateId, v: PROTOCOLE_MODELE });

  const onConnect = () => {
    if (detache) return;
    rejoindre();
    liaison.renvoyer();
  };

  const onDisconnect = () => {
    if (detache) return;
    signaler(false);
    oublierEnvois();
    const autres = [...awareness.getStates().keys()].filter((id) => id !== doc.clientID);
    if (autres.length) removeAwarenessStates(awareness, autres, 'distant');
  };

  const retirerEcouteurs = () => {
    socket.off('modele:etat', onEtat);
    socket.off('modele:update', onUpdateDistant);
    socket.off('modele:journal', onJournalMsg);
    socket.off('modele:revision', onRevisionMsg);
    socket.off('modele:erreur', onErreurMsg);
    socket.off('connect', onConnect);
    socket.off('disconnect', onDisconnect);
  };

  const detacherTout = ({ envoyerRetrait }) => {
    if (detache) return;
    detache = true;
    if (minuterie) clearTimeout(minuterie);
    minuterie = null;
    retirerEcouteurs();
    oublierEnvois();
    detacher({ envoyerRetrait });
    signaler(false);
  };

  function onErreurMsg(msg) {
    if (!dumodele(msg) || detache) return;
    const code = msg.code;
    if (code === 'debit') {
      signaler(false);
      if (minuterie) return;
      minuterie = setTimeout(() => {
        minuterie = null;
        if (!detache) rejoindre();
      }, DELAI_REJOIN_MS);
      return;
    }
    if (CODES_TERMINAUX.has(code)) {
      detacherTout({ envoyerRetrait: false });
      if (onErreur) onErreur(code);
      return;
    }
    if (onErreur) onErreur(typeof code === 'string' ? code : 'indisponible');
  }

  attacher();
  socket.on('modele:etat', onEtat);
  socket.on('modele:update', onUpdateDistant);
  socket.on('modele:journal', onJournalMsg);
  socket.on('modele:revision', onRevisionMsg);
  socket.on('modele:erreur', onErreurMsg);
  socket.on('connect', onConnect);
  socket.on('disconnect', onDisconnect);
  rejoindre();

  return {
    get doc() { return doc; },
    get awareness() { return awareness; },
    connecte: () => connecte,
    attendreEnvoi(delaiMs = 3000) {
      if (enAttente === 0) return Promise.resolve(!detache && connecte);
      return new Promise((resoudre) => {
        let fait = false;
        const fin = (valeur) => {
          if (fait) return;
          fait = true;
          clearTimeout(minuteur);
          resoudre(valeur);
        };
        const minuteur = setTimeout(() => {
          attentes = attentes.filter((f) => f !== fin);
          fin(false);
        }, delaiMs);
        attentes.push(fin);
      });
    },
    rejoindre: () => { if (!detache) rejoindre(); },
    definirChamp(champ) {
      champCourant = typeof champ === 'string' ? champ : null;
      if (!detache) awareness.setLocalState({ champ: champCourant });
    },
    destroy() {
      if (detache) return;
      detacherTout({ envoyerRetrait: true });
      socket.emit('modele:quitter', { templateId });
    },
  };
}
