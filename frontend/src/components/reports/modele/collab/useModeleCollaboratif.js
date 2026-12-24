import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import * as Y from 'yjs';
import { createModeleCollabProvider } from './modeleCollabProvider';
import { aplatir, ecrire, reconstituer } from './carteModele';
import { reduire, lireChemin } from '../etatEditeur';

const DELAI_SAISIE_MS = 250;
const DELAI_CONFIRMATION_MS = 3000;
const CAPTURE_MS = 500;
const JOURNAL_MAX = 200;
const META_DEFAUT = { format: 'heimdall-report-template', version: 1 };
const VIDE = { numero: null, contenu: null };

// PostgreSQL jsonb does not keep the order of object fields.
const sortFields = (_, v) => (v && typeof v === 'object' && !Array.isArray(v)
  ? Object.fromEntries(Object.entries(v).sort(([x], [y]) => (x < y ? -1 : 1)))
  : v);
const egal = (a, b) => JSON.stringify(a, sortFields) === JSON.stringify(b, sortFields);

function metaDe(contenu) {
  const m = { format: contenu?.format ?? META_DEFAUT.format, version: contenu?.version ?? META_DEFAUT.version };
  if (contenu?.rendu !== undefined) m.rendu = contenu.rendu;
  return m;
}

function compterEcarts(a, b) {
  let n = 0;
  for (const cle of new Set([...Object.keys(a), ...Object.keys(b)])) {
    if (!egal(a[cle], b[cle])) n += 1;
  }
  return n;
}

function lirePresence(awareness) {
  const sortie = {};
  const propre = awareness.doc.clientID;
  for (const [clientId, etat] of awareness.getStates()) {
    if (clientId === propre || typeof etat?.champ !== 'string' || !etat.user) continue;
    (sortie[etat.champ] ||= []).push({ clientId, id: etat.user.id, nom: etat.user.nom, teinte: etat.user.teinte });
  }
  return sortie;
}

export default function useModeleCollaboratif(id, { socket, actif }) {
  const [base, setBase] = useState(VIDE);
  const [pret, setPret] = useState(false);
  const [connecte, setConnecte] = useState(false);
  const [erreurCollab, setErreurCollab] = useState(null);
  const [journalCollab, setJournalCollab] = useState([]);
  const [journalLocal, setJournalLocal] = useState([]);
  const [presence, setPresence] = useState({});
  const [peutAnnuler, setPeutAnnuler] = useState(false);
  const [tick, setTick] = useState(0);
  const [tentative, setTentative] = useState(0);
  const noyauRef = useRef(null);
  const courantRef = useRef(null);

  useEffect(() => {
    if (!actif || !socket) return undefined;
    const noyau = {
      origine: { modele: 'local' },
      surcouche: new Map(),
      minuteur: null,
      doc: null,
      carte: null,
      undo: null,
      liberer: null,
      provider: null,
    };
    noyauRef.current = noyau;
    const bump = () => setTick((n) => n + 1);
    const majAnnuler = () => setPeutAnnuler(noyau.surcouche.size > 0 || (noyau.undo ? noyau.undo.undoStack.length > 0 : false));
    noyau.majAnnuler = majAnnuler;

    const brancher = (doc, awareness) => {
      if (noyau.liberer) noyau.liberer();
      const carte = doc.getMap('modele');
      const undo = new Y.UndoManager(carte, { trackedOrigins: new Set([noyau.origine]), captureTimeout: CAPTURE_MS });
      const surCarte = () => bump();
      const surPile = () => majAnnuler();
      const surPresence = () => setPresence(lirePresence(awareness));
      carte.observeDeep(surCarte);
      undo.on('stack-item-added', surPile);
      undo.on('stack-item-popped', surPile);
      undo.on('stack-cleared', surPile);
      awareness.on('change', surPresence);
      noyau.doc = doc;
      noyau.carte = carte;
      noyau.undo = undo;
      noyau.liberer = () => {
        carte.unobserveDeep(surCarte);
        awareness.off('change', surPresence);
        undo.destroy();
      };
      setPresence(lirePresence(awareness));
      majAnnuler();
      bump();
    };

    const adopter = (numero, contenu) => setBase({ numero, contenu });

    const provider = createModeleCollabProvider(socket, id, {
      onDoc: brancher,
      onState: (msg) => {
        adopter(msg.numero, msg.contenuBase);
        setJournalCollab(Array.isArray(msg.journal) ? msg.journal.slice(-JOURNAL_MAX) : []);
        setErreurCollab(null);
        setPret(true);
      },
      onRevision: (msg) => {
        adopter(msg.numero, msg.contenu);
        if (noyau.undo) noyau.undo.clear();
        setJournalLocal([]);
        majAnnuler();
      },
      onJournal: (entrees) => setJournalCollab((j) => [...j, ...entrees].slice(-JOURNAL_MAX)),
      onErreur: (code) => setErreurCollab(code),
      onConnexion: (valeur) => setConnecte(valeur),
    });
    noyau.provider = provider;

    return () => {
      if (noyau.minuteur) clearTimeout(noyau.minuteur);
      noyau.minuteur = null;
      provider.destroy();
      if (noyau.liberer) noyau.liberer();
      noyauRef.current = null;
      setPret(false);
      setConnecte(false);
      setPresence({});
      setPeutAnnuler(false);
      setBase(VIDE);
      setJournalCollab([]);
      setJournalLocal([]);
    };
  }, [id, socket, actif, tentative]);

  const vider = useCallback(() => {
    const noyau = noyauRef.current;
    if (!noyau) return;
    if (noyau.minuteur) clearTimeout(noyau.minuteur);
    noyau.minuteur = null;
    if (noyau.surcouche.size === 0) return;
    const entrees = [...noyau.surcouche.values()];
    noyau.surcouche.clear();
    for (const e of entrees) ecrire(noyau.carte, e.chemin, e.valeur, noyau.origine);
    noyau.majAnnuler();
    setTick((n) => n + 1);
  }, []);

  const courant = useMemo(() => {
    const noyau = noyauRef.current;
    if (!pret || !noyau?.carte || !base.contenu) return null;
    let contenu = reconstituer(noyau.carte.toJSON(), metaDe(base.contenu));
    for (const e of noyau.surcouche.values()) contenu = reduire({ courant: contenu, journal: [] }, { type: 'modifier', chemin: e.chemin, valeur: e.valeur }).courant;
    return contenu;
  }, [pret, base, tick]);
  courantRef.current = courant;

  const modifier = useCallback((chemin, valeur, libelle, { typing = false } = {}) => {
    const noyau = noyauRef.current;
    if (!noyau || !noyau.carte || !noyau.provider.connecte() || !Array.isArray(chemin) || chemin.length === 0) return;
    const avant = courantRef.current ? lireChemin(courantRef.current, chemin) : undefined;
    setJournalLocal((j) => [...j, { chemin: chemin.join('.'), avant, apres: valeur, libelle }]);
    const cle = chemin.join('.');
    if (typing || typeof valeur === 'string' || typeof valeur === 'number') {
      noyau.surcouche.set(cle, { chemin, valeur });
      if (noyau.minuteur) clearTimeout(noyau.minuteur);
      noyau.minuteur = setTimeout(() => { noyau.minuteur = null; vider(); }, DELAI_SAISIE_MS);
      noyau.majAnnuler();
      setTick((n) => n + 1);
      return;
    }
    noyau.surcouche.delete(cle);
    vider();
    ecrire(noyau.carte, chemin, valeur, noyau.origine);
    setTick((n) => n + 1);
  }, [vider]);

  const synchroniser = useCallback(async () => {
    vider();
    const noyau = noyauRef.current;
    if (!noyau?.provider) return false;
    return noyau.provider.attendreEnvoi(DELAI_CONFIRMATION_MS);
  }, [vider]);

  const annulerMesModifications = useCallback(() => {
    const noyau = noyauRef.current;
    if (!noyau || !noyau.undo) return;
    if (noyau.minuteur) clearTimeout(noyau.minuteur);
    noyau.minuteur = null;
    noyau.surcouche.clear();
    noyau.undo.stopCapturing();
    while (noyau.undo.undoStack.length > 0) noyau.undo.undo();
    setJournalLocal([]);
    noyau.majAnnuler();
    setTick((n) => n + 1);
  }, []);

  const definirChamp = useCallback((champ) => {
    const noyau = noyauRef.current;
    if (noyau?.provider) noyau.provider.definirChamp(champ);
  }, []);

  const adopterRevision = useCallback((numero, contenu) => {
    const noyau = noyauRef.current;
    setBase({ numero, contenu });
    if (noyau?.undo) noyau.undo.clear();
    setJournalLocal([]);
  }, []);

  const relancer = useCallback(() => {
    setErreurCollab(null);
    setTentative((n) => n + 1);
  }, []);

  const nombreModifications = useMemo(() => (
    courant && base.contenu ? compterEcarts(aplatir(base.contenu), aplatir(courant)) : 0
  ), [courant, base]);

  const etat = useMemo(() => ({ numero: base.numero, base: base.contenu, courant, journal: journalLocal }), [base, courant, journalLocal]);

  return {
    pret, connecte, etat, nombreModifications, peutAnnuler, presence, journalCollab, erreurCollab,
    modifier, finSaisie: vider, synchroniser, annulerMesModifications, definirChamp, adopterRevision, relancer,
  };
}
