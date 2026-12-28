import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button, Alert, Spinner } from '../ui';
import NotebookSourcePane from './NotebookSourcePane';
import ApercuPdf from './editor/ApercuPdf';
import ExportTargetPicker from './ExportTargetPicker';
import PreviewAnnexNotice from './PreviewAnnexNotice';
import { FULL_TARGET, targetKey } from './exportTarget';
import { SectionTitlesProvider, useSectionLabel } from './sections/sectionTitles';
import PanneauRelecture from './relecture/PanneauRelecture';
import useRelecture from './relecture/useRelecture';
import PanneauCouverture from './couverture/PanneauCouverture';
import useCouverture from './couverture/useCouverture';
import PanneauSuggestions from './revue/PanneauSuggestions';
import useSuggestions from './revue/useSuggestions';
import PanneauCommentaires from './revue/PanneauCommentaires';
import useCommentaires from './revue/useCommentaires';
import BarreStatutRevue from './revue/BarreStatutRevue';
import { ContexteCommentaires } from './revue/contexteCommentaires';
import { ancresDeSelection, plageDeAncres, rangeOfExcerpt } from './revue/ancres';
import useRevue from './editor/useRevue';
import './revue/revue.css';
import { reportsAPI } from '../../utils/api';

const ReportSectionsEditor = lazy(() => import('./ReportSectionsEditor'));
const ModeHistorique = lazy(() => import('./historique/ModeHistorique'));

const LIVE_VIDE = { historique: 0, version: 0 };

const verifierTermesServeur = (caseId, termes, opts) => reportsAPI.verifierTermes(caseId, termes, opts);

export default function ReportWritingPane(props) {
  return <SectionTitlesProvider doc={props.doc}><WritingPane {...props} /></SectionTitlesProvider>;
}

function WritingPane({
  caseId, doc, awareness = null, etat = 'connexion', obsolete = false, blocage = null, onRetry, aiRaison = null, aiLoading, aiError, onPrefill,
  conflits = [], onRemplacer, onIgnorer, optionsApercu = {}, live = LIVE_VIDE, peutChoisirModele = false, onRemarques = null, ouvrirRelecture = 0, socket = null, userId = null, filCible = null,
  pseudonyms = null, interim = null, exportTarget = FULL_TARGET, onTargetChange = null, reportTlp = null,
}) {
  const { t } = useTranslation();
  const k = (cle, o) => t(`casedetail.redaction.${cle}`, o);
  const sectionLabel = useSectionLabel();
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
  const verifierTermes = reportsAPI && typeof reportsAPI.verifierTermes === 'function' ? verifierTermesServeur : undefined;
  const relecture = useRelecture({
    doc, editeurs, actif: relectureActive, visible: onglet === 'relecture' && carnetOuvert && !horsRedaction, aller, caseId, verifierTermes,
  });
  const couverture = useCouverture({
    caseId, actif: relectureActive && onglet === 'relecture' && carnetOuvert && !horsRedaction, editeurs, aller,
  });
  const revue = useRevue({ caseId, socket, userId });
  const suggestions = useSuggestions({
    caseId,
    actif: relectureActive && onglet === 'suggestions' && carnetOuvert && !horsRedaction,
    revue: revue.revue,
    utilisateurId: revue.utilisateurId,
    revision: revue.revue ? revue.revue.revision : null,
    editeurs,
    aller,
    recharger: revue.recharger,
  });
  const commentaires = useCommentaires({ caseId, actif: relectureActive, socket });
  const [brouillonCommentaire, setBrouillonCommentaire] = useState(null);
  const contexteCommentaires = useMemo(() => ({
    commenter: (editeur) => {
      const ancres = ancresDeSelection(editeur);
      if (!ancres) return;
      setBrouillonCommentaire(ancres);
      setMode('redaction');
      setCarnetOuvert(true);
      setOnglet('commentaires');
    },
  }), []);
  const voirCommentaire = useCallback((fil) => {
    const editeur = aller(fil.section);
    const plage = editeur ? plageDeAncres(editeur, fil.ancre_debut, fil.ancre_fin) || rangeOfExcerpt(editeur, fil.extrait) : null;
    if (!plage) return false;
    editeur.chain().focus().setTextSelection({ from: plage.de, to: plage.a }).scrollIntoView().run();
    return true;
  }, [aller]);
  const publierCommentaire = useCallback(async (corps) => {
    const r = await commentaires.creer(brouillonCommentaire, corps);
    if (r.ok) setBrouillonCommentaire(null);
    return r;
  }, [commentaires, brouillonCommentaire]);
  const enAttente = revue.revue && Number.isFinite(revue.revue.suggestions_en_attente) ? revue.revue.suggestions_en_attente : null;
  const nomDemandeur = revue.revue && revue.revue.demandeur && revue.revue.demandeur.nom ? revue.revue.demandeur.nom : null;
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
  useEffect(() => {
    if (!filCible) return;
    setMode('redaction');
    setCarnetOuvert(true);
    setOnglet('commentaires');
  }, [filCible]);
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
                {onglet === 'relecture' ? k('relecture.titre') : onglet === 'suggestions' ? k('revue.titre') : onglet === 'commentaires' ? k('revue.commentaires.titre') : k('editeur.carnet')}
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
          <BarreStatutRevue
            caseId={caseId}
            etat={revue}
            onVoirSuggestions={() => { setMode('redaction'); setCarnetOuvert(true); setOnglet('suggestions'); }}
            onHistorique={() => setMode('historique')}
          />
          {revue.estRelecteur && !horsRedaction && (
            <p className="fl-revue-bandeau">{nomDemandeur ? k('revue.bandeau_relecteur', { demandeur: nomDemandeur }) : k('revue.bandeau_relecteur_sans_nom')}</p>
          )}
          {apercu && onTargetChange && (
            <div className="fl-redac-apercu-target">
              <ExportTargetPicker caseId={caseId} target={exportTarget} onChange={onTargetChange} reportTlp={reportTlp} pseudonyms={pseudonyms} />
              <PreviewAnnexNotice caseId={caseId} target={exportTarget} />
            </div>
          )}
          {apercu && <ApercuPdf key={`${targetKey(exportTarget)}:${Boolean(pseudonyms?.active)}`} caseId={caseId} doc={doc} options={optionsApercu} onChoiceRequired={pseudonyms?.reload} />}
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
                    {k('prefill_conflit', { count: conflits.length, sections: conflits.map((c) => sectionLabel(c)).join(', ') })}
                    {' '}
                    <Button size="sm" variant="ghost" onClick={onRemplacer} disabled={!synchro}>{k('prefill_remplacer')}</Button>
                    <Button size="sm" variant="ghost" onClick={onIgnorer} disabled={!synchro}>{k('prefill_garder')}</Button>
                  </>
                )}
              />
            </div>
          )}
          <ContexteCommentaires.Provider value={contexteCommentaires}>
          <Suspense fallback={<div className="fl-redac-attente"><Spinner text={k('editeur.chargement')} /></div>}>
            <ReportSectionsEditor caseId={caseId} doc={doc} awareness={awareness} etat={etat} obsolete={obsolete} blocage={blocage} onRetry={onRetry} peutChoisirModele={peutChoisirModele} onEditeurs={setEditeurs} apiRef={apiEditeur} interim={interim} />
          </Suspense>
          </ContexteCommentaires.Provider>
          </div>
        </div>
        <div className="fl-redac-colonne fl-redac-colonne-carnet" id="fl-redac-carnet" hidden={!carnetOuvert || horsRedaction}>
          <div className="fl-redac-segments fl-relecture-onglets" role="group" aria-label={k('relecture.panneau')}>
            <button type="button" className="fl-redac-segment" aria-pressed={onglet === 'carnet' ? 'true' : 'false'} onClick={() => setOnglet('carnet')}>{ke('carnet')}</button>
            <button type="button" className="fl-redac-segment" aria-pressed={onglet === 'relecture' ? 'true' : 'false'} onClick={() => setOnglet('relecture')}>
              {relectureActive ? k('relecture.onglet', { count: relecture.actives.length }) : k('relecture.titre')}
            </button>
            <button type="button" className="fl-redac-segment" aria-pressed={onglet === 'suggestions' ? 'true' : 'false'} onClick={() => setOnglet('suggestions')}>
              {enAttente === null ? k('revue.titre') : k('revue.onglet', { count: enAttente })}
            </button>
            <button type="button" className="fl-redac-segment" aria-pressed={onglet === 'commentaires' ? 'true' : 'false'} onClick={() => setOnglet('commentaires')}>
              {commentaires.statut === 'ok' ? k('revue.commentaires.titre_nombre', { count: commentaires.ouverts }) : k('revue.commentaires.titre')}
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
              onRemplacer={relecture.remplacer}
            />
          </div>
          <div hidden={onglet !== 'suggestions'}>
            <PanneauSuggestions
              actif={relectureActive}
              statut={suggestions.statut}
              items={suggestions.items}
              decidables={suggestions.decidables}
              onVoir={suggestions.voir}
              onDecider={suggestions.decider}
              onRecharger={suggestions.recharger}
              total={suggestions.total}
              suivante={suggestions.suivante}
              tronque={suggestions.tronque}
              onSuivantes={suggestions.suivantes}
              onToutCharger={suggestions.toutCharger}
            />
          </div>
          <div hidden={onglet !== 'commentaires'}>
            <PanneauCommentaires
              caseId={caseId}
              filCible={filCible}
              visible={onglet === 'commentaires' && carnetOuvert && !horsRedaction}
              actif={relectureActive}
              statut={commentaires.statut}
              fils={commentaires.fils}
              utilisateurId={revue.utilisateurId}
              brouillon={brouillonCommentaire}
              onPublier={publierCommentaire}
              onAnnulerBrouillon={() => setBrouillonCommentaire(null)}
              onVoir={voirCommentaire}
              onRepondre={commentaires.repondre}
              onModifier={commentaires.modifier}
              onResoudre={commentaires.resoudre}
              onSupprimer={commentaires.supprimer}
              onRecharger={commentaires.recharger}
            />
          </div>
          <div className="fl-relecture-couverture" hidden={onglet !== 'relecture'}>
            <PanneauCouverture
              actif={relectureActive}
              statut={couverture.statut}
              elements={couverture.elements}
              ecartes={couverture.ecartes}
              tronque={couverture.tronque}
              delai={couverture.delai}
              onRecharger={couverture.recharger}
              onInserer={couverture.inserer}
              onRelier={couverture.relier}
              onEcarter={couverture.ecarter}
              onRetirer={couverture.retirer}
            />
          </div>
        </div>
      </div>
    </div>
  );
}
