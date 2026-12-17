import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { modelesAPI } from './modelesAPI';

const STATUTS = { 403: 'interdit', 404: 'exemple_introuvable', 409: 'modeles_max' };
const CODES = new Set(['exemple_introuvable', 'modeles_max', 'nom_invalide', 'caractere_interdit']);

function codeErreur(err) {
  const code = err?.response?.data?.code;
  if (CODES.has(code)) return code;
  return STATUTS[err?.response?.status] || 'echec';
}

export default function PartirExemple({ onCree }) {
  const { t } = useTranslation();
  const k = (c, o) => t(`modeleEditeur.exemples.${c}`, o);
  const [ouvert, setOuvert] = useState(false);
  const [statut, setStatut] = useState('repos');
  const [liste, setListe] = useState([]);
  const [choix, setChoix] = useState(null);
  const [nom, setNom] = useState('');
  const [envoi, setEnvoi] = useState(false);
  const [erreur, setErreur] = useState(null);

  const charger = async () => {
    setStatut('chargement');
    try {
      const { data } = await modelesAPI.exemples();
      setListe(Array.isArray(data) ? data : []);
      setStatut('pret');
    } catch {
      setStatut('erreur');
    }
  };

  const ouvrir = () => { setOuvert(true); charger(); };
  const fermer = () => { setOuvert(false); setChoix(null); setErreur(null); setNom(''); };
  const choisir = (ex) => { setChoix(ex); setNom(ex.nom); setErreur(null); };

  const creer = async () => {
    setEnvoi(true);
    setErreur(null);
    try {
      const { data } = await modelesAPI.copierExemple(choix.id, nom.trim());
      fermer();
      onCree(data.template);
    } catch (err) {
      setErreur(codeErreur(err));
    } finally {
      setEnvoi(false);
    }
  };

  if (!ouvert) {
    return (
      <div className="fl-mod-import">
        <button type="button" className="fl-mod-action" onClick={ouvrir}>{k('action')}</button>
      </div>
    );
  }

  return (
    <div className="fl-mod-import">
      {statut === 'chargement' && <p className="fl-mod-aide" role="status">{k('chargement')}</p>}
      {statut === 'erreur' && (
        <>
          <p className="fl-mod-erreur" role="alert">{k('erreur_chargement')}</p>
          <button type="button" className="fl-mod-action" onClick={charger}>{k('reessayer')}</button>
        </>
      )}
      {statut === 'pret' && liste.length === 0 && <p className="fl-mod-aide">{k('aucun')}</p>}
      {statut === 'pret' && !choix && liste.length > 0 && (
        <ul className="fl-mod-exemples">
          {liste.map((ex) => (
            <li key={ex.id}>
              <button type="button" className="fl-mod-action fl-mod-exemple" onClick={() => choisir(ex)}>
                <span className="fl-mod-exemple-nom">{ex.nom}</span>
                <span className="fl-mod-aide">{ex.description}</span>
              </button>
            </li>
          ))}
        </ul>
      )}
      {choix && (
        <div className="fl-mod-import-form">
          <label className="fl-mod-champ">
            <span className="fl-mod-libelle">{k('nom')}</span>
            <input type="text" className="fl-mod-saisie" value={nom} maxLength={120} disabled={envoi} onChange={(ev) => setNom(ev.target.value)} />
          </label>
          <span className="fl-mod-ligne">
            <button type="button" className="fl-mod-action fl-mod-action-forte" disabled={envoi || !nom.trim()} onClick={creer}>{k('creer')}</button>
            <button type="button" className="fl-mod-action" disabled={envoi} onClick={() => setChoix(null)}>{k('retour')}</button>
          </span>
        </div>
      )}
      {envoi && <p className="fl-mod-aide" role="status">{k('en_cours')}</p>}
      {erreur && <p className="fl-mod-erreur" role="alert">{k(`erreur.${erreur}`)}</p>}
      <button type="button" className="fl-mod-action" disabled={envoi} onClick={fermer}>{k('fermer')}</button>
    </div>
  );
}
