import { Suspense, lazy, useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Spinner } from '../ui';
import './pleinePage.css';

const InvestigationWorkspace = lazy(() => import('../investigation/InvestigationWorkspace'));

export default function PleinePageRapport({ caseId, numero, titre, visible, vue, onVue, onRetour, children }) {
  const { t } = useTranslation();
  const k = (cle) => t(`casedetail.redaction.plein.${cle}`);
  const retour = useRef(null);
  const investigation = vue === 'investigation';
  const [investigationVue, setInvestigationVue] = useState(investigation);
  if (investigation && !investigationVue) setInvestigationVue(true);

  useEffect(() => {
    if (!visible) return undefined;
    document.body.classList.add('fl-plein-page');
    if (retour.current) retour.current.focus({ preventScroll: true });
    return () => document.body.classList.remove('fl-plein-page');
  }, [visible]);

  return (
    <section className="fl-plein" aria-label={k('titre')} hidden={!visible}>
      <header className="fl-plein-entete">
        <button type="button" className="fl-redac-action" ref={retour} onClick={onRetour}>{k('retour')}</button>
        <div className="fl-redac-segments" role="group" aria-label={k('vue')}>
          <button type="button" className="fl-redac-segment" aria-pressed={investigation ? 'false' : 'true'} onClick={() => onVue('rapport')}>{k('rapport')}</button>
          <button type="button" className="fl-redac-segment" aria-pressed={investigation ? 'true' : 'false'} onClick={() => onVue('investigation')}>{t('casedetail.tab_investigation')}</button>
        </div>
        <span className="fl-plein-dossier" title={titre}>
          <span className="fl-plein-numero">{numero}</span>
          {titre}
        </span>
      </header>
      <div className="fl-plein-vue" hidden={investigation}>{children}</div>
      <div className="fl-plein-vue fl-plein-investigation" hidden={!investigation}>
        {investigationVue && <Suspense fallback={<Spinner />}><InvestigationWorkspace caseId={caseId} /></Suspense>}
      </div>
    </section>
  );
}
