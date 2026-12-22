import { useCallback, useEffect, useMemo, useState } from 'react';
import { reportsAPI } from '../../../utils/api';

const CODES = new Set([
  'ancre_invalide', 'corps_invalide', 'reponse_a_reponse', 'reponse_non_resolvable', 'modification_vide', 'resolu_invalide', 'non_auteur',
  'non_autorise', 'introuvable', 'trop_de_fils', 'trop_de_reponses', 'plafond_auteur', 'limite', 'mention_invalide', 'mention_trop_nombreuses',
]);

const minuscule = (v) => (typeof v === 'string' ? v.toLowerCase() : '');

export function codeCommentaire(e) {
  const reponse = e && e.response ? e.response : null;
  if (!reponse) return 'erreur';
  const code = reponse.data && typeof reponse.data.code === 'string' ? reponse.data.code : '';
  if (CODES.has(code)) return code;
  if (reponse.status === 429) return 'limite';
  if (reponse.status === 403) return 'non_autorise';
  if (reponse.status === 404) return 'introuvable';
  return 'erreur';
}

export default function useCommentaires({ caseId, actif, socket = null }) {
  const [etat, setEtat] = useState({ statut: 'repos', fils: [] });
  const [version, setVersion] = useState(0);
  const recharger = useCallback(() => setVersion((v) => v + 1), []);

  useEffect(() => {
    if (!actif || !caseId || !reportsAPI || typeof reportsAPI.commentaires !== 'function') return undefined;
    const controle = new AbortController();
    setEtat((precedent) => (precedent.statut === 'ok' ? precedent : { statut: 'chargement', fils: precedent.fils }));
    (async () => {
      try {
        const { data } = await reportsAPI.commentaires(caseId, { signal: controle.signal });
        if (controle.signal.aborted) return;
        const fils = data && Array.isArray(data.commentaires) ? data.commentaires.filter((f) => f && typeof f.id === 'string') : null;
        setEtat(fils ? { statut: 'ok', fils } : { statut: 'erreur', fils: [] });
      } catch {
        if (!controle.signal.aborted) setEtat({ statut: 'erreur', fils: [] });
      }
    })();
    return () => controle.abort();
  }, [actif, caseId, version]);

  useEffect(() => {
    if (!actif || !caseId || !socket || typeof socket.on !== 'function') return undefined;
    const surMessage = (message) => {
      if (!message || minuscule(message.caseId) === minuscule(caseId)) recharger();
    };
    socket.on('report:commentaires', surMessage);
    socket.on('connect', recharger);
    return () => {
      socket.off('report:commentaires', surMessage);
      socket.off('connect', recharger);
    };
  }, [actif, caseId, socket, recharger]);

  const executer = useCallback(async (appel) => {
    try {
      await appel();
      recharger();
      return { ok: true };
    } catch (e) {
      const code = codeCommentaire(e);
      if (code === 'introuvable') recharger();
      return { ok: false, code };
    }
  }, [recharger]);

  const creer = useCallback((ancres, corps) => executer(() => reportsAPI.creerCommentaire(caseId, {
    section: ancres.section, ancre_debut: ancres.ancre_debut, ancre_fin: ancres.ancre_fin, corps,
  })), [caseId, executer]);
  const repondre = useCallback((id, corps) => executer(() => reportsAPI.repondreCommentaire(caseId, id, corps)), [caseId, executer]);
  const modifier = useCallback((id, corps) => executer(() => reportsAPI.modifierCommentaire(caseId, id, { corps })), [caseId, executer]);
  const resoudre = useCallback((id, resolu) => executer(() => reportsAPI.modifierCommentaire(caseId, id, { resolu })), [caseId, executer]);
  const supprimer = useCallback((id) => executer(() => reportsAPI.supprimerCommentaire(caseId, id)), [caseId, executer]);

  const ouverts = useMemo(() => etat.fils.filter((f) => f.resolu !== true).length, [etat.fils]);

  return {
    statut: etat.statut, fils: etat.fils, ouverts, recharger, creer, repondre, modifier, resoudre, supprimer,
  };
}
