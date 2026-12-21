import { useCallback, useEffect, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { reportsAPI } from '../../../utils/api';
import useDialogue from './useDialogue';
import { corpsTransition, transitionner } from './transitionRevue';
import './revue.css';

export default function DialogueDemandeRevue({ caseId, revision = 0, onAnnuler, onFait }) {
  const { t } = useTranslation();
  const k = (cle, o) => t(`casedetail.redaction.revue.demande.${cle}`, o);
  const ke = (cle, o) => t(`casedetail.redaction.revue.barre.${cle}`, o);
  const identifiant = useId();
  const { racine, circuler } = useDialogue(onAnnuler);
  const [etat, setEtat] = useState({ statut: 'chargement', relecteurs: [] });
  const [choix, setChoix] = useState('');
  const [occupe, setOccupe] = useState(false);
  const [erreur, setErreur] = useState('');
  const [essai, setEssai] = useState(0);

  useEffect(() => {
    const controle = new AbortController();
    setEtat({ statut: 'chargement', relecteurs: [] });
    (async () => {
      try {
        const { data } = await reportsAPI.relecteursRevue(caseId, { signal: controle.signal });
        if (controle.signal.aborted) return;
        const liste = data && Array.isArray(data.relecteurs) ? data.relecteurs.filter((r) => r && typeof r.id === 'string') : null;
        setEtat(liste ? { statut: 'ok', relecteurs: liste } : { statut: 'erreur', relecteurs: [] });
      } catch {
        if (!controle.signal.aborted) setEtat({ statut: 'erreur', relecteurs: [] });
      }
    })();
    return () => controle.abort();
  }, [caseId, essai]);

  const reessayer = useCallback(() => setEssai((n) => n + 1), []);

  const envoyer = async () => {
    if (!choix || occupe) return;
    setOccupe(true);
    setErreur('');
    const r = await transitionner(caseId, corpsTransition({ revision }, 'en_relecture', { relecteurId: choix }));
    setOccupe(false);
    if (r.ok) {
      onFait();
      return;
    }
    setErreur(ke(`err_${r.code}`));
    if (r.code === 'revue_concurrente' || r.code === 'relecteur_non_independant') {
      if (r.code === 'relecteur_non_independant') setChoix('');
      reessayer();
    }
  };

  const libelleRole = (role) => t(`casedetail.redaction.revue.demande.role_${role}`, { defaultValue: role || '' });

  let corps;
  if (etat.statut === 'chargement') {
    corps = <p className="fl-revue-etat" role="status">{k('chargement')}</p>;
  } else if (etat.statut === 'erreur') {
    corps = (
      <p className="fl-revue-erreur" role="alert">
        {k('erreur')}
        {' '}
        <button type="button" className="fl-redac-action" onClick={reessayer}>{t('casedetail.redaction.revue.reessayer')}</button>
      </p>
    );
  } else if (etat.relecteurs.length === 0) {
    corps = <p className="fl-revue-etat">{k('vide')}</p>;
  } else {
    corps = (
      <ul className="fl-revue-relecteurs">
        {etat.relecteurs.map((r) => (
          <li key={r.id} className={r.eligible ? 'fl-revue-relecteur' : 'fl-revue-relecteur fl-revue-relecteur-grise'}>
            <label>
              <input
                type="radio"
                name={`${identifiant}-relecteur`}
                value={r.id}
                checked={choix === r.id}
                disabled={!r.eligible}
                onChange={() => setChoix(r.id)}
              />
              <span className="fl-revue-relecteur-nom">{r.nom || r.id}</span>
              <span className="fl-revue-relecteur-detail">
                {r.eligible ? libelleRole(r.role) : (r.raison === 'a_ecrit' ? k('raison_a_ecrit') : k('raison_inconnue'))}
              </span>
            </label>
          </li>
        ))}
      </ul>
    );
  }

  return (
    <div className="fl-modal-overlay">
      <div
        ref={racine}
        className="fl-modal fl-revue-dialogue"
        role="dialog"
        aria-modal="true"
        aria-labelledby={`${identifiant}-titre`}
        onKeyDown={circuler}
      >
        <h2 className="fl-modal-header fl-revue-dialogue-titre" id={`${identifiant}-titre`}>{k('titre')}</h2>
        <div className="fl-modal-body">
          <p className="fl-revue-sous-titre">{k('relecteur')}</p>
          {corps}
          {erreur && <p className="fl-revue-erreur" role="alert">{erreur}</p>}
          <p className="fl-revue-note">{k('aide')}</p>
        </div>
        <div className="fl-modal-footer fl-revue-dialogue-actions">
          <button type="button" className="fl-redac-action" onClick={onAnnuler}>{k('annuler')}</button>
          <button type="button" className="fl-redac-action fl-redac-action-primaire" disabled={!choix || occupe} onClick={envoyer}>
            {occupe ? k('envoi') : k('envoyer')}
          </button>
        </div>
      </div>
    </div>
  );
}
