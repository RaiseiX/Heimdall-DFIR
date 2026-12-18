import { lazy, Suspense, useCallback, useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button, Alert, Spinner } from '../ui';
import NotebookSourcePane from './NotebookSourcePane';
import ApercuPdf from './editor/ApercuPdf';
import { libelleSection } from './editor/sections';
import PanneauRelecture from './relecture/PanneauRelecture';
import useRelecture from './relecture/useRelecture';

const ReportSectionsEditor = lazy(() => import('./ReportSectionsEditor'));
const ModeHistorique = lazy(() => import('./historique/ModeHistorique'));

const LIVE_VIDE = { historique: 0, version: 0 };

export default function ReportWritingPane({
  caseId, doc, awareness = null, etat = 'connexion', obsolete = false, blocage = null, onRetry, aiRaison = null, aiLoading, aiError, onPrefill,
  conflits = [], onRemplacer, onIgnorer, optionsApercu = {}, live = LIVE_VIDE, peutChoisirModele = false, onRemarques = null, ouvrirRelecture = 0,
}) {
  const { t } = useTranslation();
  const k = (cle, o) => t(`casedetail.redaction.${cle}`, o);
  const synchro = etat === 'synchro';
  const ke = (cle) => t(`casedetail.redaction.editeur.${cle}`);
  const [carnetOuvert, setCarnetOuvert] = useState(true);
  const [mode, setMode] = useState('redaction');
  const [onglet, setOnglet] = useState('carnet');
  const [editeurs, setEditeurs] = useState({});
  const apiEditeur = useRef(null);
  const apercuPossible = synchro && !obsolete && !blocage;
  const apercu = mode === 'apercu' && apercuPossible;
  const historique = mode === 'historique';
  const horsRedaction = apercu || historique;
  const relectureActive = synchro && !obsolete && !blocage;
  const aller = useCallback((cle) => (apiEditeur.current ? apiEditeur.current.aller(cle) : null), []);
  const relecture = useRelecture({
    doc, editeurs, actif: relectureActive, visible: onglet === 'relecture' && carnetOuvert && !horsRedaction, aller,
  });
  const surRemarques = useRef(onRemarques);
  surRemarques.current = onRemarques;
  const signatureActives = relecture.actives.map((r) => r.empreinte).join('|');
  const derniereSignature = useRef(null);
  useEffect(() => {
    if (derniereSignature.current === signatureActives) return;
    derniereSignature.current = signatureActives;
    if (surRemarques.current) surRemarques.current(relecture.actives);
  }, [signatureActives, relecture.actives]);
  const dernierOuvrir = useRef(ouvrirRelecture);
  useEffect(() => {
    if (dernierOuvrir.current === ouvrirRelecture) return;
    dernierOuvrir.current = ouvrirRelecture;
    setMode('redaction');
    setCarnetOuvert(true);
    setOnglet('relecture');
  }, [ouvrirRelecture]);
  const raisonRelecture = blocage ? 'blocage' : obsolete ? 'obsolete' : 'connexion';
  return (
    <div className="fl-redac">
      <div className={carnetOuvert && !horsRedaction ? 'fl-redac-grille' : 'fl-redac-grille fl-redac-sans-carnet'}>
        <div className="fl-redac-colonne">
          <div className="fl-redac-barre fl-redac-barre-editeur">
            <h2 className="fl-redac-titre">{k('titre')}</h2>
            <div className="fl-redac-segments" role="group" aria-label={ke('mode')}>
              <button type="button" className="fl-redac-segment" aria-pressed={horsRedaction ? 'false' : 'true'} onClick={() => setMode('redaction')}>{ke('mode_redaction')}</button>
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
              <button type="button" className="fl-redac-segment" aria-pressed={historique ? 'true' : 'false'} onClick={() => setMode('historique')}>{ke('mode_historique')}</button>
              {!apercuPossible && <span className="sr-only" id="fl-redac-apercu-aide">{ke('apercu_hors_synchro')}</span>}
            </div>
            <span className="fl-redac-espace" />
            {!horsRedaction && (
              <>
              {aiRaison && <span className="fl-redac-raison">{k(`raison_ia_${aiRaison}`)}</span>}
              <button
                type="button"
                className="fl-redac-action"
                aria-expanded={carnetOuvert ? 'true' : 'false'}
                aria-controls="fl-redac-carnet"
                onClick={() => setCarnetOuvert((o) => !o)}
              >
                {onglet === 'relecture' ? k('relecture.titre') : k('editeur.carnet')}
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
          {historique && (
            <Suspense fallback={<div className="fl-redac-attente"><Spinner text={ke('chargement')} /></div>}>
              <ModeHistorique caseId={caseId} live={live} />
            </Suspense>
          )}
          <div hidden={horsRedaction}>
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
            <ReportSectionsEditor caseId={caseId} doc={doc} awareness={awareness} etat={etat} obsolete={obsolete} blocage={blocage} onRetry={onRetry} peutChoisirModele={peutChoisirModele} onEditeurs={setEditeurs} apiRef={apiEditeur} />
          </Suspense>
          </div>
        </div>
        <div className="fl-redac-colonne fl-redac-colonne-carnet" id="fl-redac-carnet" hidden={!carnetOuvert || horsRedaction}>
          <div className="fl-redac-segments fl-relecture-onglets" role="group" aria-label={k('relecture.panneau')}>
            <button type="button" className="fl-redac-segment" aria-pressed={onglet === 'carnet' ? 'true' : 'false'} onClick={() => setOnglet('carnet')}>{ke('carnet')}</button>
            <button type="button" className="fl-redac-segment" aria-pressed={onglet === 'relecture' ? 'true' : 'false'} onClick={() => setOnglet('relecture')}>
              {relectureActive ? k('relecture.onglet', { count: relecture.actives.length }) : k('relecture.titre')}
            </button>
          </div>
          <div hidden={onglet !== 'carnet'}>
            <NotebookSourcePane caseId={caseId} doc={doc} etat={etat} />
          </div>
          <div hidden={onglet !== 'relecture'}>
            <PanneauRelecture
              actif={relectureActive}
              raison={raisonRelecture}
              langue={relecture.langue}
              actives={relecture.actives}
              ignoreesPresentes={relecture.ignoreesPresentes}
              choisie={relecture.choisie}
              onLangue={relecture.definirLangue}
              onVoir={relecture.selectionner}
              onIgnorer={relecture.ignorer}
              onReactiver={relecture.reactiver}
            />
          </div>
        </div>
      </div>
    </div>
  );
}
