import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { reportsAPI } from '../../../utils/api';
import { NOM_SUGGESTION } from '../collab/suggestionRapport';

const minuscule = (v) => (typeof v === 'string' ? v.toLowerCase() : '');
const statutHttp = (e) => (e && e.response ? e.response.status : 0);

export const PAGE_SUGGESTIONS = 100;
export const TOUT_DECIDER_MAX = 500;
const PAGES_MAX = 60;

function lirePage(data) {
  if (!data || !Array.isArray(data.suggestions)) return null;
  const items = data.suggestions.filter((s) => s && typeof s.id === 'string');
  const total = Number.isInteger(data.total) && data.total >= 0 ? data.total : items.length;
  const suivante = Number.isInteger(data.suivante) && data.suivante > 0 ? data.suivante : null;
  return { items, total, suivante, tronque: data.tronque === true };
}

export function codeDecision(e) {
  const s = statutHttp(e);
  const code = e && e.response && e.response.data ? e.response.data.code : null;
  if (s === 409 && code === 'suggestion_ambigue') return 'suggestion_ambigue';
  if (s === 403) return 'decision_non_autorisee';
  if (s === 404) return 'suggestion_introuvable';
  if (s === 409) return 'conflit';
  if (s === 413) return 'trop';
  if (code === 'decision_non_autorisee') return 'decision_non_autorisee';
  return 'erreur';
}

export function peutDecider(revue, utilisateurId, suggestion) {
  if (!revue || typeof revue.statut !== 'string') return false;
  const moi = minuscule(utilisateurId);
  if (moi === '' || minuscule(suggestion && suggestion.auteur) === moi) return false;
  if (revue.statut === 'brouillon') return true;
  if (revue.statut !== 'en_relecture') return false;
  return minuscule(revue.demandeur && revue.demandeur.id) === moi;
}

export function plageSuggestion(editeur, id) {
  if (!editeur || editeur.isDestroyed) return null;
  let de = null;
  let a = null;
  editeur.state.doc.descendants((noeud, debut) => {
    if (!noeud.isText) return true;
    const marque = noeud.marks.find((m) => m.type.name === NOM_SUGGESTION);
    if (marque && marque.attrs.id === id) {
      de = de === null ? debut : Math.min(de, debut);
      a = a === null ? debut + noeud.nodeSize : Math.max(a, debut + noeud.nodeSize);
    }
    return false;
  });
  return de === null ? null : { de, a };
}

function nomAuteur(revue, utilisateurId, auteur) {
  const id = minuscule(auteur);
  if (id === minuscule(utilisateurId)) return { role: 'moi', nom: null };
  const candidats = revue ? [revue.relecteur, revue.demandeur] : [];
  const trouve = candidats.find((p) => p && minuscule(p.id) === id && typeof p.nom === 'string' && p.nom);
  return trouve ? { role: 'nom', nom: trouve.nom } : { role: 'autre', nom: null };
}

export default function useSuggestions({ caseId, actif, revue, utilisateurId, revision, editeurs, aller, recharger }) {
  const [etat, setEtat] = useState({ statut: 'repos', items: [], total: 0, suivante: null, tronque: false });
  const [version, setVersion] = useState(0);
  const controle = useRef(null);
  const courant = useRef(etat);
  courant.current = etat;
  const enCours = useRef(null);

  useEffect(() => {
    if (!actif || !caseId || !reportsAPI || typeof reportsAPI.suggestions !== 'function') return undefined;
    const ctrl = new AbortController();
    controle.current = ctrl;
    setEtat((precedent) => (precedent.statut === 'ok' ? precedent : { ...precedent, statut: 'chargement' }));
    (async () => {
      try {
        const { data } = await reportsAPI.suggestions(caseId, { signal: ctrl.signal, limite: PAGE_SUGGESTIONS });
        if (ctrl.signal.aborted) return;
        const lue = lirePage(data);
        setEtat(lue ? { statut: 'ok', ...lue } : { statut: 'erreur', items: [], total: 0, suivante: null, tronque: false });
      } catch {
        if (ctrl.signal.aborted) return;
        setEtat({ statut: 'erreur', items: [], total: 0, suivante: null, tronque: false });
      }
    })();
    return () => ctrl.abort();
  }, [actif, caseId, revision, version]);

  const suivantes = useCallback(async () => {
    const depart = courant.current;
    if (depart.statut !== 'ok' || depart.suivante === null || !reportsAPI || typeof reportsAPI.suggestions !== 'function') return { ok: false };
    if (enCours.current) return enCours.current;
    const ctrl = controle.current;
    const requete = (async () => {
      try {
        const { data } = await reportsAPI.suggestions(caseId, { signal: ctrl ? ctrl.signal : undefined, limite: PAGE_SUGGESTIONS, apres: depart.suivante });
        if (ctrl && ctrl.signal.aborted) return { ok: false };
        const lue = lirePage(data);
        if (!lue) return { ok: false };
        setEtat((precedent) => {
          const connus = new Set(precedent.items.map((s) => s.id));
          const nouveaux = lue.items.filter((s) => !connus.has(s.id));
          return {
            ...precedent,
            items: [...precedent.items, ...nouveaux],
            total: lue.total,
            suivante: nouveaux.length === 0 ? null : lue.suivante,
          };
        });
        const connus = new Set(depart.items.map((s) => s.id));
        const progres = lue.items.some((s) => !connus.has(s.id));
        courant.current = {
          ...courant.current,
          items: progres ? [...depart.items, ...lue.items.filter((s) => !connus.has(s.id))] : depart.items,
          suivante: progres ? lue.suivante : null,
        };
        return { ok: true };
      } catch {
        return { ok: false };
      } finally {
        enCours.current = null;
      }
    })();
    enCours.current = requete;
    return requete;
  }, [caseId]);

  const toutCharger = useCallback(async () => {
    for (let i = 0; i < PAGES_MAX && courant.current.suivante !== null; i += 1) {
      const r = await suivantes();
      if (!r.ok) return { ok: false };
    }
    return { ok: true };
  }, [suivantes]);

  const rechargerListe = useCallback(() => setVersion((v) => v + 1), []);

  const items = useMemo(() => etat.items.map((s) => ({
    ...s,
    peut: s.ambigue !== true && peutDecider(revue, utilisateurId, s),
    auteurAffiche: nomAuteur(revue, utilisateurId, s.auteur),
  })), [etat.items, revue, utilisateurId]);

  const decider = useCallback(async (ids, decision) => {
    const corps = ids === null ? { toutes: true, decision } : { ids, decision };
    try {
      const { data } = await reportsAPI.deciderSuggestions(caseId, corps);
      rechargerListe();
      if (recharger) recharger();
      const ambigues = data && Number.isFinite(data.ambigues) ? data.ambigues : 0;
      return {
        ok: true,
        decidees: data && Number.isFinite(data.decidees) ? data.decidees : 0,
        ignorees: data && Number.isFinite(data.ignorees) ? data.ignorees : 0,
        ...(ambigues > 0 ? { ambigues } : {}),
      };
    } catch (e) {
      const code = codeDecision(e);
      if (code === 'suggestion_introuvable' || code === 'decision_non_autorisee' || code === 'suggestion_ambigue') {
        rechargerListe();
        if (recharger) recharger();
      }
      return { ok: false, code };
    }
  }, [caseId, rechargerListe, recharger]);

  const voir = useCallback((suggestion) => {
    const ed = aller ? aller(suggestion.section) : (editeurs || {})[suggestion.section];
    const plage = plageSuggestion(ed, suggestion.id);
    if (!plage) return false;
    ed.chain().focus().setTextSelection({ from: plage.de, to: plage.a }).scrollIntoView().run();
    return true;
  }, [aller, editeurs]);

  const decidables = useMemo(() => items.filter((s) => s.peut), [items]);

  return {
    statut: etat.statut, items, decidables, decider, voir, recharger: rechargerListe,
    total: etat.total, suivante: etat.suivante, tronque: etat.tronque, suivantes, toutCharger,
  };
}
