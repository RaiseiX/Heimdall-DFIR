import { useEffect, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { reportsAPI } from '../../../utils/api';
import { useSectionLabel } from '../sections/sectionTitles';
import useDialogue from './useDialogue';
import ApprovalTemplates from './ApprovalTemplates';
import { audienceLabel } from '../exportTarget';
import { corpsTransition, transitionner } from './transitionRevue';
import './revue.css';

export default function DialogueApprobation({ caseId, revue, onAnnuler, onFait, onRenvoyer, onVoirSuggestions }) {
  const { t } = useTranslation();
  const k = (cle, o) => t(`casedetail.redaction.revue.approbation.${cle}`, o);
  const ke = (cle, o) => t(`casedetail.redaction.revue.barre.${cle}`, o);
  const kr = (cle, o) => t(`casedetail.redaction.${cle}`, o);
  const sectionLabel = useSectionLabel();
  const identifiant = useId();
  const { racine, circuler } = useDialogue(onAnnuler);
  const [ouverts, setOuverts] = useState({ statut: 'chargement', n: 0 });
  const [confirme, setConfirme] = useState(false);
  const [occupe, setOccupe] = useState(false);
  const [modelsShown, setModelsShown] = useState(false);
  const [erreur, setErreur] = useState(null);
  const enAttente = revue && Number.isFinite(revue.suggestions_en_attente) ? revue.suggestions_en_attente : 0;

  useEffect(() => {
    const controle = new AbortController();
    (async () => {
      try {
        const { data } = await reportsAPI.commentaires(caseId, { signal: controle.signal });
        if (controle.signal.aborted) return;
        const fils = data && Array.isArray(data.commentaires) ? data.commentaires : null;
        setOuverts(fils ? { statut: 'ok', n: fils.filter((f) => f && f.resolu !== true).length } : { statut: 'erreur', n: 0 });
      } catch {
        if (!controle.signal.aborted) setOuverts({ statut: 'erreur', n: 0 });
      }
    })();
    return () => controle.abort();
  }, [caseId]);

  const exigeCase = (ouverts.statut === 'ok' && ouverts.n > 0) || (erreur && erreur.code === 'commentaires_a_confirmer');
  const bloque = enAttente > 0 || occupe || !modelsShown || ouverts.statut === 'chargement' || (exigeCase && !confirme);

  const approuver = async () => {
    if (bloque) return;
    setOccupe(true);
    setErreur(null);
    const r = await transitionner(caseId, corpsTransition(revue, 'approuve', { confirmerCommentaires: exigeCase && confirme }));
    setOccupe(false);
    if (r.ok) {
      onFait();
      return;
    }
    setErreur(r);
  };

  const titles = (sections) => sections.map((s) => sectionLabel(s)).join(', ');
  const perAudience = erreur?.code === 'sections_obligatoires_vides' ? erreur.audiences || [] : [];
  let messageErreur = '';
  if (perAudience.length) {
    messageErreur = t('casedetail.report_export.empty_by_audience');
  } else if (erreur) {
    messageErreur = erreur.code === 'sections_obligatoires_vides' && erreur.sections.length > 0
      ? k('sections_vides', { sections: erreur.sections.map((s) => sectionLabel(s)).join(', ') })
      : ke(`err_${erreur.code}`);
  }

  let phraseCase = k('confirmation_inconnu');
  if (ouverts.statut === 'ok' && ouverts.n > 0) phraseCase = k('confirmation', { count: ouverts.n });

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
          <p className="fl-revue-sous-titre">{k('aide')}</p>
          <ApprovalTemplates caseId={caseId} onReady={setModelsShown} />
          <ul className="fl-revue-compteurs">
            <li className="fl-revue-compteur">
              <span>{k('suggestions')}</span>
              <span className="fl-revue-valeur">{enAttente}</span>
            </li>
            <li className="fl-revue-compteur">
              <span>{k('commentaires')}</span>
              <span className="fl-revue-valeur">{ouverts.statut === 'ok' ? ouverts.n : ''}</span>
            </li>
          </ul>
          {enAttente > 0 && (
            <p className="fl-revue-erreur">
              {k('suggestions_bloquent')}
              {' '}
              <button type="button" className="fl-redac-action" onClick={onVoirSuggestions}>{k('voir_suggestions')}</button>
            </p>
          )}
          {ouverts.statut === 'chargement' && <p className="fl-revue-etat" role="status">{k('comptage_chargement')}</p>}
          {ouverts.statut === 'erreur' && !exigeCase && <p className="fl-revue-etat" role="status">{k('comptage_erreur')}</p>}
          {exigeCase && (
            <label className="fl-revue-confirmation-case">
              <input type="checkbox" checked={confirme} onChange={(e) => setConfirme(e.target.checked)} />
              <span>{phraseCase}</span>
            </label>
          )}
          {messageErreur && (
            <div className="fl-revue-erreur" role="alert">
              <p className="fl-revue-erreur">{messageErreur}</p>
              {(erreur?.conflicts || []).map((c) => (
                <p key={`${c.audience}-${c.section}`} className="fl-revue-erreur">
                  {t('casedetail.redaction.sections.title_conflict', { audience: audienceLabel(t, c.audience), own: c.audience_title, main: c.main_title })}
                </p>
              ))}
              {perAudience.map((a) => (
                <p key={a.audience} className="fl-revue-erreur">{t('casedetail.report_export.empty_for', { audience: audienceLabel(t, a.audience), sections: titles(a.sections) })}</p>
              ))}
            </div>
          )}
          <p className="fl-revue-note">{k('note')}</p>
        </div>
        <div className="fl-modal-footer fl-revue-dialogue-actions">
          <button type="button" className="fl-redac-action" onClick={onRenvoyer}>{k('renvoyer')}</button>
          <span className="fl-revue-decision">
            <button type="button" className="fl-redac-action" onClick={onAnnuler}>{k('annuler')}</button>
            <button type="button" className="fl-redac-action fl-redac-action-primaire" disabled={bloque} onClick={approuver}>
              {occupe ? k('envoi') : k('approuver')}
            </button>
          </span>
        </div>
      </div>
    </div>
  );
}
