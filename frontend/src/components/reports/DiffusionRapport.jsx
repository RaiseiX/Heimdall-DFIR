import { useEffect, useId, useRef } from 'react';
import { useParams } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import useRevue from './editor/useRevue';
import { audienceLabel } from './exportTarget';
import { INTERIM, INTERIM_BLOCKED, SECTION_REFUSED, isFinal } from './reportGeneration';
import './revue/revue.css';
import './exportTarget.css';

const CHOIX = ['brouillon', INTERIM, 'finale'];
const STATUTS_FINALE = ['approuve', 'livre'];

export default function DiffusionRapport({ valeur, onChange, desactive = false, caseId = null, refusedAudience = null, interim = null }) {
  const { t } = useTranslation();
  const params = useParams();
  const identifiant = useId();
  const revue = useRevue({ caseId: caseId || params.id || null });
  const refusal = useRef(null);
  if (!refusedAudience) refusal.current = null;
  else if (refusal.current?.audience !== refusedAudience || refusal.current.revision === undefined) refusal.current = { audience: refusedAudience, revision: revue.revision };
  // A new review revision means a new approval, so an earlier refusal no longer applies.
  const refused = Boolean(refusedAudience) && refusal.current.revision === revue.revision;
  const permise = STATUTS_FINALE.includes(revue.statut) && !refused;
  let note = '';
  if (!permise) {
    if (refused) note = t('casedetail.report_export.final_audience_refused', { audience: audienceLabel(t, refusedAudience) });
    else if (revue.statut) note = t('casedetail.report_diffusion.finale_indisponible');
    else if (revue.erreur) note = t('casedetail.report_diffusion.finale_erreur');
    else note = t('casedetail.report_diffusion.finale_verification');
  }
  const lacking = interim && INTERIM_BLOCKED.includes(interim.section) ? interim.section : null;
  // Said before the review as well, because the section has to be part of what is approved.
  const interimNote = lacking && (valeur === INTERIM || !permise || SECTION_REFUSED.includes(lacking)) ? t(`casedetail.report_interim.section_${lacking}`, { number: interim.number, line: interim.line || '…' }) : '';
  const surChangement = useRef(onChange);
  surChangement.current = onChange;
  useEffect(() => {
    if (isFinal(valeur) && revue.statut && !permise) surChangement.current('brouillon');
  }, [valeur, revue.statut, permise]);

  return (
    <>
      <span className="fl-redac-segments" role="group" aria-label={t('casedetail.report_diffusion.libelle')}>
        {CHOIX.map((c) => {
          const bloque = isFinal(c) && !permise;
          return (
            <button
              key={c}
              type="button"
              className="fl-redac-segment"
              aria-pressed={valeur === c}
              aria-describedby={[bloque && `${identifiant}-note`, c === INTERIM && interimNote && `${identifiant}-interim`].filter(Boolean).join(' ') || undefined}
              disabled={desactive || bloque}
              onClick={() => onChange(c)}
            >
              {c !== INTERIM ? t(`casedetail.report_diffusion.${c}`)
                : interim && interim.number ? t('casedetail.report_interim.step', { number: interim.number }) : t('casedetail.report_interim.step_unknown')}
            </button>
          );
        })}
      </span>
      {interimNote && <span id={`${identifiant}-interim`} className="fl-revue-note fl-final-note">{interimNote}</span>}
      {note && <span className={`${revue.erreur && !revue.statut ? 'fl-revue-erreur' : 'fl-revue-note'} fl-final-note`} id={`${identifiant}-note`} role={revue.erreur && !revue.statut ? 'alert' : undefined}>{note}</span>}
    </>
  );
}
