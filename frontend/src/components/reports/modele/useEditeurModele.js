import { useCallback, useEffect, useRef, useState } from 'react';
import { modelesAPI } from './modelesAPI';
import { etatInitial } from './etatEditeur';
import useModeleCollaboratif from './collab/useModeleCollaboratif';

const VIDE = { numero: null, base: null, courant: null, journal: [] };

function erreurDepuis(err) {
  const data = err?.response?.data || {};
  if (data.code === 'revision_depassee') return { code: data.code, derniere: data.details?.derniere ?? null };
  if (data.code === 'modele_invalide' && Array.isArray(data.details)) {
    const champs = {};
    for (const e of data.details) {
      if (!e || typeof e.chemin !== 'string') continue;
      const chemin = e.chemin.replace(/\[(\d+)\]/g, '.$1');
      if (!(chemin in champs)) champs[chemin] = String(e.message ?? '');
    }
    return { code: data.code, champs };
  }
  return { code: typeof data.code === 'string' ? data.code : 'erreur_serveur' };
}

export default function useEditeurModele(id, { ecriture, socket = null }) {
  const [modele, setModele] = useState(null);
  const [etatRest, setEtatRest] = useState(VIDE);
  const [statut, setStatut] = useState('chargement');
  const [erreur, setErreur] = useState(null);
  const [enCours, setEnCours] = useState(false);
  const actif = useRef(0);

  const modifiable = Boolean(ecriture && modele && modele.origine !== 'integre' && !modele.archive_le);
  const collab = useModeleCollaboratif(id, { socket, actif: modifiable });

  const charger = useCallback(async () => {
    const jeton = ++actif.current;
    setStatut('chargement');
    try {
      const { data } = await modelesAPI.lire(id);
      if (jeton !== actif.current) return;
      setModele(data);
      setEtatRest(etatInitial(data.revision));
      setErreur(null);
      setStatut('pret');
    } catch (err) {
      if (jeton !== actif.current) return;
      setErreur(erreurDepuis(err));
      setStatut('erreur');
    }
  }, [id]);

  useEffect(() => {
    charger();
    return () => { actif.current += 1; };
  }, [charger]);

  const saisieActive = modifiable && collab.pret && collab.connecte;
  const enSession = modifiable && collab.pret;
  const etat = enSession && collab.etat.courant ? collab.etat : etatRest;

  const modifier = useCallback((chemin, valeur, libelle, options) => {
    if (!saisieActive) return;
    collab.modifier(chemin, valeur, libelle, options);
  }, [saisieActive, collab.modifier]);

  const annuler = useCallback(() => {
    collab.annulerMesModifications();
    setErreur(null);
  }, [collab.annulerMesModifications]);

  const enregistrer = useCallback(async () => {
    if (!saisieActive || enCours) return;
    setEnCours(true);
    try {
      if (!(await collab.synchroniser())) {
        setErreur({ code: 'synchronisation' });
        return;
      }
      const { data } = await modelesAPI.enregistrerCollab(id, collab.etat.numero);
      if (data?.revision?.numero > collab.etat.numero) collab.adopterRevision(data.revision.numero, data.revision.contenu);
      setErreur(null);
    } catch (err) {
      setErreur(erreurDepuis(err));
    } finally {
      setEnCours(false);
    }
  }, [id, saisieActive, enCours, collab.etat.numero, collab.synchroniser, collab.adopterRevision]);

  const dupliquer = useCallback(async (nom) => {
    try {
      const { data } = await modelesAPI.dupliquer(id, nom);
      return data;
    } catch (err) {
      setErreur(erreurDepuis(err));
      return null;
    }
  }, [id]);

  const recharger = useCallback(async () => {
    collab.relancer();
    await charger();
  }, [charger, collab.relancer]);

  return {
    modele,
    statut,
    erreur,
    enCours,
    etat,
    modifiable,
    saisieActive,
    enSession,
    connecte: enSession && collab.connecte,
    erreurCollab: collab.erreurCollab,
    nombreModifications: enSession ? collab.nombreModifications : 0,
    peutAnnuler: enSession && collab.peutAnnuler,
    presence: enSession ? collab.presence : {},
    journalCollab: enSession ? collab.journalCollab : [],
    modifier,
    finSaisie: collab.finSaisie,
    definirChamp: collab.definirChamp,
    annuler,
    enregistrer,
    dupliquer,
    recharger,
  };
}
