import { useCallback, useEffect, useSyncExternalStore } from 'react';
import { reportsAPI } from '../../../utils/api';

const VIDE = Object.freeze({ revue: null, statut: null, chargement: false, erreur: false });
const magasins = new Map();

const minuscule = (v) => (typeof v === 'string' ? v.toLowerCase() : '');

export function utilisateurCourant() {
  try {
    const brut = globalThis.localStorage && globalThis.localStorage.getItem('heimdall_user');
    const utilisateur = brut ? JSON.parse(brut) : null;
    return utilisateur && typeof utilisateur.id === 'string' ? utilisateur.id : '';
  } catch {
    return '';
  }
}

function creer() {
  return { etat: VIDE, abonnes: new Set(), controle: null, refs: 0 };
}

function publier(magasin, etat) {
  magasin.etat = etat;
  magasin.abonnes.forEach((notifier) => notifier());
}

async function charger(caseId) {
  const magasin = magasins.get(caseId);
  if (!magasin || !reportsAPI || typeof reportsAPI.revue !== 'function') return;
  if (magasin.controle) magasin.controle.abort();
  const controle = new AbortController();
  magasin.controle = controle;
  publier(magasin, { ...magasin.etat, chargement: true });
  try {
    const { data } = await reportsAPI.revue(caseId, { signal: controle.signal });
    if (controle.signal.aborted) return;
    magasin.controle = null;
    publier(magasin, {
      revue: data || null,
      statut: data && typeof data.statut === 'string' ? data.statut : null,
      chargement: false,
      erreur: false,
    });
  } catch {
    if (controle.signal.aborted) return;
    magasin.controle = null;
    publier(magasin, { ...magasin.etat, chargement: false, erreur: true });
  }
}

export function reinitialiserRevue() {
  magasins.forEach((magasin) => { if (magasin.controle) magasin.controle.abort(); });
  magasins.clear();
}

export default function useRevue({ caseId = null, socket = null, userId = null } = {}) {
  const abonner = useCallback((notifier) => {
    if (!caseId) return () => {};
    let magasin = magasins.get(caseId);
    if (!magasin) {
      magasin = creer();
      magasins.set(caseId, magasin);
    }
    magasin.abonnes.add(notifier);
    return () => {
      magasin.abonnes.delete(notifier);
    };
  }, [caseId]);
  const lire = useCallback(() => {
    const magasin = caseId ? magasins.get(caseId) : null;
    return magasin ? magasin.etat : VIDE;
  }, [caseId]);
  const etat = useSyncExternalStore(abonner, lire, () => VIDE);

  useEffect(() => {
    if (!caseId) return undefined;
    let magasin = magasins.get(caseId);
    if (!magasin) {
      magasin = creer();
      magasins.set(caseId, magasin);
    }
    magasin.refs += 1;
    if (magasin.refs === 1) charger(caseId);
    return () => {
      magasin.refs -= 1;
      if (magasin.refs === 0) {
        if (magasin.controle) magasin.controle.abort();
        if (magasins.get(caseId) === magasin) magasins.delete(caseId);
      }
    };
  }, [caseId]);

  useEffect(() => {
    if (!caseId || !socket || typeof socket.on !== 'function') return undefined;
    const surRevue = (message) => {
      if (!message || minuscule(message.caseId) === minuscule(caseId)) charger(caseId);
    };
    const surConnexion = () => charger(caseId);
    socket.on('report:revue', surRevue);
    socket.on('connect', surConnexion);
    return () => {
      socket.off('report:revue', surRevue);
      socket.off('connect', surConnexion);
    };
  }, [caseId, socket]);

  useEffect(() => {
    if (!caseId || socket) return undefined;
    const surFocus = () => charger(caseId);
    window.addEventListener('focus', surFocus);
    return () => window.removeEventListener('focus', surFocus);
  }, [caseId, socket]);

  const recharger = useCallback(() => (caseId ? charger(caseId) : Promise.resolve()), [caseId]);
  const moi = minuscule(userId || utilisateurCourant());
  const { revue, statut } = etat;
  const idRelecteur = minuscule(revue && revue.relecteur && revue.relecteur.id);
  const idDemandeur = minuscule(revue && revue.demandeur && revue.demandeur.id);
  return {
    revue,
    statut,
    revision: revue?.revision,
    chargement: etat.chargement,
    erreur: etat.erreur,
    recharger,
    utilisateurId: moi,
    estRelecteur: statut === 'en_relecture' && moi !== '' && moi === idRelecteur,
    estDemandeur: statut === 'en_relecture' && moi !== '' && moi === idDemandeur,
  };
}
