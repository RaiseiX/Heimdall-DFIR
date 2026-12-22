import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { reportsAPI } from '../../../utils/api';
import { segmenterCorps } from './mentionsPersonnes';

const DELAI_MS = 150;
const ATTENTE_DEFAUT_MS = 1000;
const ATTENTE_MAX_MS = 5000;
const ATTENTE_IDS_MAX_MS = 30000;
const REPOS = { statut: 'repos', items: [] };
const IDS_MAX = 50;

const minuscule = (v) => (typeof v === 'string' ? v.toLowerCase() : '');

function personneValide(p) {
  return Boolean(p) && typeof p.id === 'string' && p.id !== '' && typeof p.nom === 'string' && p.nom.trim() !== '' && typeof p.username === 'string';
}

function lire(data) {
  const brut = data && Array.isArray(data.personnes) ? data.personnes : [];
  return brut.filter(personneValide).map((p) => ({ id: p.id, nom: p.nom, username: p.username }));
}

function attente(erreur, plafond = ATTENTE_MAX_MS) {
  const h = erreur && erreur.response && erreur.response.headers;
  const brut = h ? (h['retry-after'] ?? (typeof h.get === 'function' ? h.get('retry-after') : undefined)) : undefined;
  const secondes = Number(brut);
  if (!Number.isFinite(secondes) || secondes <= 0) return ATTENTE_DEFAUT_MS;
  return Math.min(secondes * 1000, plafond);
}

function auteursDe(fils) {
  const registre = new Map();
  const noter = (a) => {
    if (a && typeof a.id === 'string' && typeof a.nom === 'string' && a.nom.trim() !== '') {
      registre.set(minuscule(a.id), { id: a.id, nom: a.nom, username: typeof a.username === 'string' ? a.username : a.id.slice(0, 8) });
    }
  };
  (Array.isArray(fils) ? fils : []).forEach((f) => {
    noter(f && f.auteur);
    ((f && f.reponses) || []).forEach((r) => noter(r && r.auteur));
  });
  return registre;
}

function idsMentionnes(fils) {
  const ids = new Set();
  const lireCorps = (m) => segmenterCorps(m && m.corps).forEach((x) => { if (x.type === 'mention') ids.add(minuscule(x.id)); });
  (Array.isArray(fils) ? fils : []).forEach((f) => {
    lireCorps(f);
    ((f && f.reponses) || []).forEach(lireCorps);
  });
  return ids;
}

export default function usePersonnes({ caseId, actif, fils = [] }) {
  const [registre, setRegistre] = useState(() => new Map());
  const [etat, setEtat] = useState({ statut: 'repos' });
  const [version, setVersion] = useState(0);
  const recharger = useCallback(() => setVersion((v) => v + 1), []);

  const ajouter = useCallback((liste) => {
    if (!Array.isArray(liste) || liste.length === 0) return;
    setRegistre((precedent) => {
      let change = false;
      const suivant = new Map(precedent);
      liste.filter(personneValide).forEach((p) => {
        const cle = minuscule(p.id);
        const connu = suivant.get(cle);
        if (!connu || connu.nom !== p.nom || connu.username !== p.username) {
          suivant.set(cle, { id: p.id, nom: p.nom, username: p.username });
          change = true;
        }
      });
      return change ? suivant : precedent;
    });
  }, []);

  useEffect(() => {
    if (!actif || !caseId || !reportsAPI || typeof reportsAPI.personnesCommentaires !== 'function') return undefined;
    const controle = new AbortController();
    setEtat({ statut: 'chargement', caseId });
    (async () => {
      try {
        const { data } = await reportsAPI.personnesCommentaires(caseId, { signal: controle.signal });
        if (controle.signal.aborted) return;
        ajouter(lire(data));
        setEtat({ statut: 'ok', caseId });
      } catch {
        if (!controle.signal.aborted) setEtat({ statut: 'erreur', caseId });
      }
    })();
    return () => controle.abort();
  }, [actif, caseId, version, ajouter]);

  const auteurs = useMemo(() => auteursDe(fils), [fils]);
  const demandes = useRef(new Set());
  const pause = useRef(0);
  const [reveil, setReveil] = useState(0);

  useEffect(() => {
    demandes.current = new Set();
    pause.current = 0;
    setRegistre((precedent) => (precedent.size === 0 ? precedent : new Map()));
  }, [caseId]);

  useEffect(() => {
    if (!actif || !caseId || etat.statut === 'repos' || etat.statut === 'chargement' || etat.caseId !== caseId) return undefined;
    if (!reportsAPI || typeof reportsAPI.personnesCommentaires !== 'function') return undefined;
    if (Date.now() < pause.current) return undefined;
    const manquants = [...idsMentionnes(fils)].filter((id) => !registre.has(id) && !auteurs.has(id) && !demandes.current.has(id));
    if (manquants.length === 0) return undefined;
    const enVol = new Set(manquants);
    const dossierDemandes = demandes.current;
    manquants.forEach((id) => dossierDemandes.add(id));
    const controle = new AbortController();
    (async () => {
      for (let i = 0; i < manquants.length; i += IDS_MAX) {
        const lot = manquants.slice(i, i + IDS_MAX);
        try {
          const { data } = await reportsAPI.personnesCommentaires(caseId, { ids: lot, signal: controle.signal });
          if (controle.signal.aborted) return;
          lot.forEach((id) => enVol.delete(id));
          ajouter(lire(data));
        } catch (erreur) {
          if (controle.signal.aborted) return;
          if (erreur && erreur.response && erreur.response.status === 429) {
            const delai = attente(erreur, ATTENTE_IDS_MAX_MS);
            pause.current = Date.now() + delai;
            enVol.forEach((id) => dossierDemandes.delete(id));
            enVol.clear();
            setTimeout(() => { if (demandes.current === dossierDemandes) setReveil((n) => n + 1); }, delai);
            return;
          }
          lot.forEach((id) => enVol.delete(id));
        }
      }
    })();
    return () => {
      controle.abort();
      enVol.forEach((id) => dossierDemandes.delete(id));
    };
  }, [actif, caseId, etat.statut, etat.caseId, fils, registre, auteurs, ajouter, reveil]);

  const resoudre = useCallback((id) => {
    const cle = minuscule(id);
    return registre.get(cle) || auteurs.get(cle) || null;
  }, [registre, auteurs]);

  return { statut: etat.statut, resoudre, ajouter, recharger };
}

export function useRecherchePersonnes({ caseId, requete, actif, ajouter }) {
  const [etat, setEtat] = useState(REPOS);
  const rappel = useRef(ajouter);
  rappel.current = ajouter;

  useEffect(() => {
    if (!actif || !caseId || typeof requete !== 'string' || !reportsAPI || typeof reportsAPI.personnesCommentaires !== 'function') {
      setEtat((precedent) => (precedent.statut === 'repos' ? precedent : REPOS));
      return undefined;
    }
    const ctrl = new AbortController();
    let minuteur = null;
    setEtat({ statut: 'chargement', items: [] });

    const lancer = (tentative, delai) => {
      minuteur = setTimeout(async () => {
        try {
          const { data } = await reportsAPI.personnesCommentaires(caseId, { q: requete, signal: ctrl.signal });
          if (ctrl.signal.aborted) return;
          const items = lire(data);
          if (rappel.current) rappel.current(items);
          setEtat({ statut: items.length ? 'ok' : 'vide', items });
        } catch (erreur) {
          if (ctrl.signal.aborted) return;
          if (erreur && erreur.response && erreur.response.status === 429) {
            setEtat({ statut: 'limite', items: [] });
            if (tentative === 0) lancer(1, attente(erreur));
            return;
          }
          setEtat({ statut: 'erreur', items: [] });
        }
      }, delai);
    };
    lancer(0, DELAI_MS);

    return () => {
      ctrl.abort();
      clearTimeout(minuteur);
    };
  }, [caseId, requete, actif]);

  return etat;
}
