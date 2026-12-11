import { lazy, Suspense, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button, Alert, Spinner } from '../ui';
import NotebookSourcePane from './NotebookSourcePane';
import ApercuPdf from './editor/ApercuPdf';
import { libelleSection } from './editor/sections';

const ReportSectionsEditor = lazy(() => import('./ReportSectionsEditor'));

export default function ReportWritingPane({
  caseId, doc, awareness = null, etat = 'connexion', obsolete = false, blocage = null, onRetry, aiRaison = null, aiLoading, aiError, onPrefill,
  conflits = [], onRemplacer, onIgnorer, optionsApercu = {},
}) {
  const { t } = useTranslation();
  const k = (cle, o) => t(`casedetail.redaction.${cle}`, o);
  const synchro = etat === 'synchro';
  const ke = (cle) => t(`casedetail.redaction.editeur.${cle}`);
  const [carnetOuvert, setCarnetOuvert] = useState(true);
  const [mode, setMode] = useState('redaction');
  const apercuPossible = synchro && !obsolete && !blocage;
  const apercu = mode === 'apercu' && apercuPossible;
  return (
    <div className="fl-redac">
      <div className={carnetOuvert && !apercu ? 'fl-redac-grille' : 'fl-redac-grille fl-redac-sans-carnet'}>
        <div className="fl-redac-colonne">
          <div className="fl-redac-barre fl-redac-barre-editeur">
            <h2 className="fl-redac-titre">{k('titre')}</h2>
            <div className="fl-redac-segments" role="group" aria-label={ke('mode')}>
              <button type="button" className="fl-redac-segment" aria-pressed={apercu ? 'false' : 'true'} onClick={() => setMode('redaction')}>{ke('mode_redaction')}</button>
              <button
                type="button"
                className="fl-redac-segment"
                aria-pressed={apercu ? 'true' : 'false'}
                aria-describedby={apercuPossible ? undefined : 'fl-redac-apercu-aide'}
                disabled={!apercuPossible}
                onClick={() => setMode('apercu')}
              >
                {ke('mode_apercu')}
              </button>
              {!apercuPossible && <span className="sr-only" id="fl-redac-apercu-aide">{ke('apercu_hors_synchro')}</span>}
            </div>
            <span className="fl-redac-espace" />
            {!apercu && (
              <>
              {aiRaison && <span className="fl-redac-raison">{k(`raison_ia_${aiRaison}`)}</span>}
              <button
                type="button"
                className="fl-redac-action"
                aria-expanded={carnetOuvert ? 'true' : 'false'}
                aria-controls="fl-redac-carnet"
                onClick={() => setCarnetOuvert((o) => !o)}
              >
                {k('editeur.carnet')}
              </button>
              <Button
                size="sm"
                variant="ghost"
                loading={aiLoading}
                onClick={onPrefill}
                disabled={Boolean(aiRaison) || !synchro || obsolete || Boolean(blocage)}
              >
                {k('prefill_ia')}
              </Button>
              </>
            )}
          </div>
          {apercu && <ApercuPdf caseId={caseId} doc={doc} options={optionsApercu} />}
          <div hidden={apercu}>
          {etat === 'connexion' && (
            <div className="fl-redac-attente"><Spinner text={k('connexion_brouillon')} /></div>
          )}
          {aiError && <div className="fl-redac-alerte"><Alert message={aiError} /></div>}
          {conflits.length > 0 && (
            <div className="fl-redac-alerte">
              <Alert
                variant="warn"
                message={(
                  <>
                    {k('prefill_conflit', { count: conflits.length, sections: conflits.map((c) => libelleSection(k, c)).join(', ') })}
                    {' '}
                    <Button size="sm" variant="ghost" onClick={onRemplacer} disabled={!synchro}>{k('prefill_remplacer')}</Button>
                    <Button size="sm" variant="ghost" onClick={onIgnorer} disabled={!synchro}>{k('prefill_garder')}</Button>
                  </>
                )}
              />
            </div>
          )}
          <Suspense fallback={<div className="fl-redac-attente"><Spinner text={k('editeur.chargement')} /></div>}>
            <ReportSectionsEditor caseId={caseId} doc={doc} awareness={awareness} etat={etat} obsolete={obsolete} blocage={blocage} onRetry={onRetry} />
          </Suspense>
          </div>
        </div>
        <div className="fl-redac-colonne fl-redac-colonne-carnet" id="fl-redac-carnet" hidden={!carnetOuvert || apercu}>
          <NotebookSourcePane caseId={caseId} doc={doc} etat={etat} />
        </div>
      </div>
    </div>
  );
}
