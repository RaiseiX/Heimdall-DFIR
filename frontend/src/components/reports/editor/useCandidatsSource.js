import { useEffect, useState } from 'react';
import { reportsAPI } from '../../../utils/api';
import { refValide } from '../collab/lienSource';

export const LIMITE_CANDIDATS = 20;
const DELAI_MS = 200;
const ATTENTE_DEFAUT_MS = 1000;
const ATTENTE_MAX_MS = 5000;
const MIN_PREUVE_IOC = 2;
const MAX_PREUVE_IOC = 128;
const MAX_EVENEMENT = 256;

const REPOS = { statut: 'repos', items: [], partiel: false };

function attente(erreur) {
  const h = erreur && erreur.response && erreur.response.headers;
  const brut = h ? (h['retry-after'] ?? (typeof h.get === 'function' ? h.get('retry-after') : undefined)) : undefined;
  const secondes = Number(brut);
  if (!Number.isFinite(secondes) || secondes <= 0) return ATTENTE_DEFAUT_MS;
  return Math.min(secondes * 1000, ATTENTE_MAX_MS);
}

function requeteAcceptable(type, q) {
  if (type === 'evenement') return q.length <= MAX_EVENEMENT;
  return q.length >= MIN_PREUVE_IOC && q.length <= MAX_PREUVE_IOC;
}

function lire(data) {
  const brut = data && Array.isArray(data.items) ? data.items : [];
  return brut
    .filter((i) => i && typeof i.libelle === 'string' && refValide(i.ref))
    .map((i) => ({
      ref: i.ref,
      libelle: i.libelle,
      ts: typeof i.ts === 'string' ? i.ts : null,
      sha256: typeof i.sha256 === 'string' ? i.sha256 : null,
    }));
}

export function useCandidatsSource({ caseId, type, requete, actif = true }) {
  const [etat, setEtat] = useState(REPOS);
  const q = typeof requete === 'string' ? requete.trim() : '';

  useEffect(() => {
    if (!actif || !caseId || !requeteAcceptable(type, q)) {
      setEtat((precedent) => (precedent.statut === 'repos' ? precedent : REPOS));
      return undefined;
    }
    const ctrl = new AbortController();
    let minuteur = null;
    setEtat({ ...REPOS, statut: 'chargement' });

    const lancer = (tentative, delai) => {
      minuteur = setTimeout(async () => {
        try {
          const { data } = await reportsAPI.candidatsSource(caseId, { type, q, limite: LIMITE_CANDIDATS, signal: ctrl.signal });
          if (ctrl.signal.aborted) return;
          const items = lire(data);
          setEtat({ statut: items.length ? 'ok' : 'vide', items, partiel: items.length >= LIMITE_CANDIDATS });
        } catch (erreur) {
          if (ctrl.signal.aborted) return;
          if (erreur && erreur.response && erreur.response.status === 429) {
            setEtat({ ...REPOS, statut: 'limite' });
            if (tentative === 0) lancer(1, attente(erreur));
            return;
          }
          setEtat({ ...REPOS, statut: 'erreur' });
        }
      }, delai);
    };
    lancer(0, DELAI_MS);

    return () => {
      ctrl.abort();
      clearTimeout(minuteur);
    };
  }, [caseId, type, q, actif]);

  return etat;
}

export default useCandidatsSource;
