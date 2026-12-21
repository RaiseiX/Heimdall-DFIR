import { useEffect, useId, useRef } from 'react';
import { useParams } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import useRevue from './editor/useRevue';
import './revue/revue.css';

const CHOIX = ['brouillon', 'finale'];
const STATUTS_FINALE = ['approuve', 'livre'];

export default function DiffusionRapport({ valeur, onChange, desactive = false, caseId = null }) {
  const { t } = useTranslation();
  const params = useParams();
  const identifiant = useId();
  const revue = useRevue({ caseId: caseId || params.id || null });
  const permise = STATUTS_FINALE.includes(revue.statut);
  let note = '';
  if (!permise) {
    if (revue.statut) note = t('casedetail.report_diffusion.finale_indisponible');
    else if (revue.erreur) note = t('casedetail.report_diffusion.finale_erreur');
    else note = t('casedetail.report_diffusion.finale_verification');
  }
  const surChangement = useRef(onChange);
  surChangement.current = onChange;
  useEffect(() => {
    if (valeur === 'finale' && revue.statut && !permise) surChangement.current('brouillon');
  }, [valeur, revue.statut, permise]);

  return (
    <>
      <span className="fl-redac-segments" role="group" aria-label={t('casedetail.report_diffusion.libelle')}>
        {CHOIX.map((c) => {
          const bloque = c === 'finale' && !permise;
          return (
            <button
              key={c}
              type="button"
              className="fl-redac-segment"
              aria-pressed={valeur === c}
              aria-describedby={bloque ? `${identifiant}-note` : undefined}
              disabled={desactive || bloque}
              onClick={() => onChange(c)}
            >
              {t(`casedetail.report_diffusion.${c}`)}
            </button>
          );
        })}
      </span>
      {note && <span className={revue.erreur && !revue.statut ? 'fl-revue-erreur' : 'fl-revue-note'} id={`${identifiant}-note`} role={revue.erreur && !revue.statut ? 'alert' : undefined}>{note}</span>}
    </>
  );
}
