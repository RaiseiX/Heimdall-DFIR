import { useEffect, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { reportsAPI } from '../../../utils/api';
import DialogueDemandeRevue from './DialogueDemandeRevue';
import DialogueApprobation from './DialogueApprobation';
import {
  MOTIF_MAX, corpsTransition, dateUtc, empreinteCourte, empreinteDeRevue, transitionner,
} from './transitionRevue';
import './revue.css';

const MOTIFS_SYSTEME = new Set(['modification_apres_approbation', 'modele_change']);

export function avisDe(transitions) {
  const liste = Array.isArray(transitions) ? transitions : [];
  const derniere = liste[liste.length - 1];
  if (!derniere || derniere.vers !== 'brouillon' || (derniere.de !== 'approuve' && derniere.de !== 'livre')) return null;
  if (MOTIFS_SYSTEME.has(derniere.motif)) {
    if (derniere.motif === 'modele_change') return { genre: 'modele' };
    return { genre: 'modification', numero: Number.isFinite(derniere.version_numero) ? derniere.version_numero : null };
  }
  return {
    genre: 'retrait',
    par: derniere.acteur && derniere.acteur.nom ? derniere.acteur.nom : null,
    motif: typeof derniere.motif === 'string' && derniere.motif !== '' ? derniere.motif : null,
  };
}

function useAvisRetour(caseId, statut, revision) {
  const [etat, setEtat] = useState({ statut: 'repos', avis: null });
  useEffect(() => {
    if (statut !== 'brouillon' || !caseId || !reportsAPI || typeof reportsAPI.journalRevue !== 'function') {
      setEtat({ statut: 'repos', avis: null });
      return undefined;
    }
    const controle = new AbortController();
    (async () => {
      try {
        const { data } = await reportsAPI.journalRevue(caseId, { signal: controle.signal });
        if (controle.signal.aborted) return;
        const transitions = data && Array.isArray(data.transitions) ? data.transitions : null;
        setEtat(transitions ? { statut: 'ok', avis: avisDe(transitions) } : { statut: 'erreur', avis: null });
      } catch {
        if (!controle.signal.aborted) setEtat({ statut: 'erreur', avis: null });
      }
    })();
    return () => controle.abort();
  }, [caseId, statut, revision]);
  return etat;
}

function Detail({ revue, k }) {
  const statut = revue.statut;
  const parts = [];
  if (statut === 'brouillon') {
    parts.push(<span key="d">{k('detail_brouillon')}</span>);
  } else if (statut === 'en_relecture') {
    const nomRel = revue.relecteur && revue.relecteur.nom ? revue.relecteur.nom : k('inconnu');
    const nomDem = revue.demandeur && revue.demandeur.nom ? revue.demandeur.nom : k('inconnu');
    parts.push(<span key="r">{k('relecteur', { nom: nomRel })}</span>);
    parts.push(<span key="dem">{k('demandee_par', { nom: nomDem })}</span>);
    if (Number.isFinite(revue.suggestions_en_attente) && revue.suggestions_en_attente > 0) {
      parts.push(<span key="s">{k('en_attente', { count: revue.suggestions_en_attente })}</span>);
    }
  } else {
    const a = revue.approbation;
    const par = a && a.approuve_par && a.approuve_par.nom ? a.approuve_par.nom : k('inconnu');
    const date = a ? dateUtc(a.approuve_le) : '';
    parts.push(<span key="p">{date ? k('approuve_par', { par, date }) : par}</span>);
    if (a && Number.isFinite(a.numero)) parts.push(<span key="v">{k('version', { numero: a.numero })}</span>);
    const hash = empreinteCourte(empreinteDeRevue(a));
    if (hash) parts.push(<span key="h" className="fl-revue-mono">{k('empreinte', { empreinte: hash })}</span>);
    if (statut === 'livre') {
      parts.push(<span key="l">{a && Number.isFinite(a.numero) ? k('livre_export', { numero: a.numero }) : k('livre_export_sans_version')}</span>);
    }
  }
  return parts.reduce((acc, p, i) => (i === 0 ? [p] : [...acc, <span key={`s${i}`} aria-hidden="true">{' · '}</span>, p]), []);
}

export default function BarreStatutRevue({
  caseId, etat, onVoirSuggestions, onHistorique,
}) {
  const { t } = useTranslation();
  const k = (cle, o) => t(`casedetail.redaction.revue.barre.${cle}`, o);
  const identifiant = useId();
  const { revue, statut, chargement, erreur, recharger, estRelecteur } = etat;
  const [ouvert, setOuvert] = useState(null);
  const [motif, setMotif] = useState('');
  const [occupe, setOccupe] = useState(false);
  const [echec, setEchec] = useState('');
  const avis = useAvisRetour(caseId, statut, revue ? revue.revision : null);

  const agir = async (corps) => {
    setOccupe(true);
    setEchec('');
    const r = await transitionner(caseId, corps);
    setOccupe(false);
    if (r.ok) {
      setOuvert(null);
      setMotif('');
      if (recharger) recharger();
      return true;
    }
    setEchec(k(`err_${r.code}`));
    if (r.code === 'revue_concurrente' && recharger) recharger();
    return false;
  };

  const fermerDialogue = () => setOuvert(null);
  const apresDialogue = () => {
    setOuvert(null);
    if (recharger) recharger();
  };

  if (!revue) {
    if (erreur) {
      return (
        <div className="fl-revue-barre" role="alert">
          <span className="fl-revue-erreur">{k('erreur')}</span>
          <button type="button" className="fl-redac-action" onClick={recharger}>{t('casedetail.redaction.revue.reessayer')}</button>
        </div>
      );
    }
    return <div className="fl-revue-barre" role="status"><span className="fl-revue-etat">{k('chargement')}</span></div>;
  }

  const peut = revue.peut || {};
  const retourBrouillon = statut === 'brouillon' && avis.avis;
  const motifOuvert = ouvert === 'renvoyer' || ouvert === 'retirer';

  const texteAvis = () => {
    const a = avis.avis;
    if (a.genre === 'modification') return a.numero === null ? k('avis_modification') : k('avis_modification_version', { numero: a.numero });
    if (a.genre === 'modele') return k('avis_modele');
    return k('avis_retrait', { par: a.par || k('inconnu') });
  };

  return (
    <section className="fl-revue-barre fl-revue-barre-statut" aria-label={k('libelle')}>
      <div className="fl-revue-barre-ligne" data-statut-revue={statut}>
        <span className={retourBrouillon ? 'fl-revue-etat-mot fl-revue-etat-alerte' : 'fl-revue-etat-mot'}>{k(`etat_${statut}`)}</span>
        <span className="fl-revue-barre-detail"><Detail revue={revue} k={k} /></span>
        <span className="fl-revue-barre-actions">
          {statut === 'brouillon' && peut.demander && (
            <button type="button" className="fl-redac-action" disabled={occupe} onClick={() => setOuvert('demande')}>{k('demander')}</button>
          )}
          {statut === 'en_relecture' && peut.approuver && (
            <button type="button" className="fl-redac-action" disabled={occupe} onClick={() => setOuvert('approbation')}>{k('approuver')}</button>
          )}
          {statut === 'en_relecture' && peut.annuler && estRelecteur && (
            <button type="button" className="fl-redac-action" disabled={occupe} onClick={() => setOuvert('renvoyer')}>{k('renvoyer')}</button>
          )}
          {statut === 'en_relecture' && peut.annuler && !estRelecteur && (
            <button type="button" className="fl-redac-action" disabled={occupe} onClick={() => agir(corpsTransition(revue, 'brouillon'))}>{k('annuler')}</button>
          )}
          {statut === 'approuve' && peut.retirer && (
            <button type="button" className="fl-redac-action" disabled={occupe} onClick={() => setOuvert('retirer')}>{k('retirer')}</button>
          )}
          {statut === 'approuve' && peut.livrer && (
            <button type="button" className="fl-redac-action" disabled={occupe} onClick={() => agir(corpsTransition(revue, 'livre'))}>{k('livrer')}</button>
          )}
          {statut === 'livre' && onHistorique && (
            <button type="button" className="fl-redac-action" onClick={onHistorique}>{k('historique')}</button>
          )}
        </span>
      </div>
      {statut === 'approuve' && !revue.livrable && <p className="fl-revue-note">{k('export_aide')}</p>}
      {statut === 'approuve' && revue.livrable && revue.packaged === false && <p className="fl-revue-note">{k('package_hint')}</p>}
      {retourBrouillon && (
        <p className="fl-revue-avis" data-avis-retour>
          {texteAvis()}
          {avis.avis.genre === 'retrait' && avis.avis.motif && (
            <>
              {' '}
              {k('avis_motif', { motif: avis.avis.motif })}
            </>
          )}
        </p>
      )}
      {statut === 'brouillon' && avis.statut === 'erreur' && <p className="fl-revue-etat" role="status">{k('avis_erreur')}</p>}
      {erreur && <p className="fl-revue-erreur" role="alert">{k('erreur')}</p>}
      {motifOuvert && (
        <div className="fl-revue-motif">
          <label htmlFor={`${identifiant}-motif`}>{k('motif')}</label>
          <textarea
            id={`${identifiant}-motif`}
            className="fl-revue-champ"
            rows={2}
            maxLength={MOTIF_MAX}
            value={motif}
            onChange={(e) => setMotif(e.target.value)}
          />
          <span className="fl-revue-note">{k('motif_max', { max: MOTIF_MAX })}</span>
          <span className="fl-revue-barre-actions">
            <button type="button" className="fl-redac-action" disabled={occupe} onClick={() => { setOuvert(null); setMotif(''); setEchec(''); }}>{k('motif_annuler')}</button>
            <button type="button" className="fl-redac-action" disabled={occupe} onClick={() => agir(corpsTransition(revue, 'brouillon', { motif }))}>
              {occupe ? k('envoi') : k('motif_envoyer')}
            </button>
          </span>
        </div>
      )}
      {echec && <p className="fl-revue-erreur" role="alert">{echec}</p>}
      {ouvert === 'demande' && (
        <DialogueDemandeRevue caseId={caseId} revision={revue.revision} onAnnuler={fermerDialogue} onFait={apresDialogue} />
      )}
      {ouvert === 'approbation' && (
        <DialogueApprobation
          caseId={caseId}
          revue={revue}
          onAnnuler={fermerDialogue}
          onFait={apresDialogue}
          onRenvoyer={() => setOuvert('renvoyer')}
          onVoirSuggestions={() => { setOuvert(null); if (onVoirSuggestions) onVoirSuggestions(); }}
        />
      )}
    </section>
  );
}
