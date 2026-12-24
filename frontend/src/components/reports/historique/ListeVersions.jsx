import { useCallback, useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { reportsAPI } from '../../../utils/api';
import { useSectionLabel } from '../sections/sectionTitles';
import { cleErreurServeur, formaterMoment, messageErreur, statutErreur } from './formats';

const NATURES_NOMMEES = new Set(['initiale', 'manuelle', 'export', 'avant_restauration', 'restauration']);

function liftedRestrictions(err) {
  const data = err?.response?.data;
  if (statutErreur(err) !== 409 || !data || (data.error !== 'restrictions_lifted' && data.code !== 'restrictions_lifted')) return null;
  const sections = (Array.isArray(data.sections) ? data.sections : [])
    .map((s) => (typeof s === 'string' ? s : s?.key || s?.cle))
    .filter(Boolean);
  return { sections, tlp: Boolean(data.tlp), digest: data.digest };
}

function LiftedWarning({ lifted }) {
  const { t } = useTranslation();
  const k = (key, o) => t(`casedetail.redaction.${key}`, o);
  const sectionLabel = useSectionLabel();
  return (
    <div role="alert">
      {lifted.sections.length > 0 && <p className="fl-hist-erreur">{k('restriction.restore_lifts', { sections: lifted.sections.map((s) => sectionLabel(s)).join(', ') })}</p>}
      {lifted.tlp && <p className="fl-hist-erreur">{k('restriction.restore_lowers_tlp')}</p>}
    </div>
  );
}

function resultatVerification(h, r) {
  if (!r.hash_ok) return { texte: h('verif_echec_empreinte'), ok: false };
  if (r.rejeu_ok === false) return { texte: h('verif_echec_rejeu'), ok: false };
  const sansRejeu = r.rejeu_ok === null || r.rejeu_ok === undefined;
  if (r.ancre_ok === false) {
    return { texte: `${sansRejeu ? h('verif_ok_sans_rejeu') : h('verif_ok')} · ${h('verif_non_ancree')}`, ok: true };
  }
  if (r.ancre_ok === true) {
    return { texte: sansRejeu ? h('verif_ok_sans_rejeu_ancre') : h('verif_ok_complet'), ok: true };
  }
  return { texte: sansRejeu ? h('verif_ok_sans_rejeu') : h('verif_ok'), ok: true };
}

function Ligne({ v, verif, confirmation, restauration, onComparer, onVerifier, onOuvrirConfirmation, onFermer, onRestaurer }) {
  const { t, i18n } = useTranslation();
  const h = (cle, o) => t(`casedetail.redaction.historique.${cle}`, o);
  const nom = v.libelle || (NATURES_NOMMEES.has(v.nature) ? h(`nature_${v.nature}`) : '');
  const empreinte = typeof v.content_hash === 'string' ? v.content_hash.slice(0, 12) : '';
  const auteur = v.auteur && v.auteur.nom ? v.auteur.nom : '';
  const lifted = restauration.lifted;
  const detail = auteur ? h('detail_version', { auteur, empreinte }) : h('detail_version_sans_auteur', { empreinte });
  return (
    <li className="fl-hist-entree">
      <div className="fl-hist-ligne">
        <span><span className="fl-hist-numero">{h('version_numero', { numero: v.numero })}</span> <span className="fl-hist-qui">{nom}</span></span>
        <time className="fl-hist-quand" dateTime={v.created_at}>{formaterMoment(v.created_at, i18n.language)}</time>
      </div>
      <div className="fl-hist-detail">{detail}</div>
      <div className="fl-hist-actions">
        <button type="button" className="fl-redac-action" data-comparer={v.id} onClick={() => onComparer(v)}>{h('comparer_courante')}</button>
        <button type="button" className="fl-redac-action" data-restaurer={v.id} aria-expanded={confirmation ? 'true' : 'false'} onClick={() => onOuvrirConfirmation(v.id)}>{h('restaurer')}</button>
        <button type="button" className="fl-redac-action" data-verifier={v.id} disabled={verif && verif.statut === 'cours'} onClick={() => onVerifier(v.id)}>{h('verifier')}</button>
        {verif && (
          <span className={verif.ok === false || verif.statut === 'erreur' ? 'fl-hist-verif fl-hist-verif-echec' : 'fl-hist-verif'} role="status">
            {verif.statut === 'cours' ? h('verification_en_cours') : verif.texte}
          </span>
        )}
      </div>
      {confirmation && (
        <div className="fl-hist-confirme" role="group" aria-label={h('restaurer_version', { numero: v.numero })}>
          <p>{h('confirmation_restauration', { numero: v.numero })}</p>
          {restauration.erreur && <p className="fl-hist-erreur" role="alert">{restauration.erreur}</p>}
          {lifted && <LiftedWarning lifted={lifted} />}
          <div className="fl-hist-actions">
            <button type="button" className="fl-redac-action fl-redac-action-primaire" disabled={restauration.envoi} onClick={() => onRestaurer(v, lifted ? lifted.digest : null)}>
              {lifted ? t('casedetail.redaction.restriction.restore_confirm') : h('restaurer_version', { numero: v.numero })}
            </button>
            <button type="button" className="fl-redac-action" onClick={onFermer}>{h('annuler')}</button>
          </div>
        </div>
      )}
    </li>
  );
}

export default function ListeVersions({ caseId, live, onChoisir, onVersions }) {
  const { t } = useTranslation();
  const h = (cle, o) => t(`casedetail.redaction.historique.${cle}`, o);
  const [etat, setEtat] = useState({ statut: 'chargement', versions: [], curseur: null, erreur: '' });
  const [suiteEnCours, setSuiteEnCours] = useState(false);
  const [libelle, setLibelle] = useState('');
  const [creation, setCreation] = useState({ envoi: false, erreur: '' });
  const [verifs, setVerifs] = useState({});
  const [confirmation, setConfirmation] = useState(null);
  const [restauration, setRestauration] = useState({ envoi: false, erreur: '', reussie: '' });
  const generation = useRef(0);

  const charger = useCallback(async () => {
    generation.current += 1;
    const ma = generation.current;
    try {
      const { data } = await reportsAPI.versions(caseId);
      if (ma !== generation.current) return;
      setEtat({ statut: 'ok', versions: Array.isArray(data && data.versions) ? data.versions : [], curseur: (data && data.curseur_suivant) || null, erreur: '' });
    } catch (err) {
      if (ma !== generation.current) return;
      setEtat((e) => ({ ...e, statut: 'erreur', erreur: messageErreur(t, err, 'erreur_versions') }));
    }
  }, [caseId, t]);

  useEffect(() => {
    if (onVersions) onVersions(etat.versions);
  }, [etat.versions, onVersions]);

  const chargerSuite = async () => {
    const ma = generation.current;
    setSuiteEnCours(true);
    try {
      const { data } = await reportsAPI.versions(caseId, { curseur: etat.curseur });
      if (ma !== generation.current) return;
      const page = Array.isArray(data && data.versions) ? data.versions : [];
      setEtat((e) => ({ statut: 'ok', versions: [...e.versions, ...page], curseur: (data && data.curseur_suivant) || null, erreur: '' }));
    } catch (err) {
      if (ma !== generation.current) return;
      setEtat((e) => ({ ...e, statut: 'erreur', erreur: messageErreur(t, err, 'erreur_versions') }));
    } finally {
      setSuiteEnCours(false);
    }
  };

  useEffect(() => {
    charger();
    return () => { generation.current += 1; };
  }, [charger, live.version]);

  const creer = async (e) => {
    e.preventDefault();
    if (creation.envoi) return;
    setCreation({ envoi: true, erreur: '' });
    try {
      await reportsAPI.creerVersion(caseId, libelle.trim());
      setLibelle('');
      setCreation({ envoi: false, erreur: '' });
      charger();
    } catch (err) {
      const erreur = statutErreur(err) === 429 && !cleErreurServeur(err) ? h('creation_trop_rapide') : messageErreur(t, err, 'creation_erreur');
      setCreation({ envoi: false, erreur });
    }
  };

  const verifier = async (id) => {
    setVerifs((v) => ({ ...v, [id]: { statut: 'cours' } }));
    try {
      const { data } = await reportsAPI.verifierVersion(caseId, id);
      const r = resultatVerification(h, data || {});
      setVerifs((v) => ({ ...v, [id]: { statut: 'fini', ...r } }));
    } catch (err) {
      setVerifs((v) => ({ ...v, [id]: { statut: 'erreur', ok: false, texte: messageErreur(t, err, 'verif_erreur') } }));
    }
  };

  const ouvrirConfirmation = (id) => {
    setRestauration({ envoi: false, erreur: '', reussie: '' });
    setConfirmation((actuel) => (actuel === id ? null : id));
  };

  const restaurer = async (v, digest) => {
    if (restauration.envoi) return;
    setRestauration((previous) => ({ envoi: true, erreur: '', reussie: '', lifted: previous.lifted }));
    try {
      if (digest) await reportsAPI.restaurerVersion(caseId, v.id, { confirm_restrictions: digest });
      else await reportsAPI.restaurerVersion(caseId, v.id);
      setConfirmation(null);
      setRestauration({ envoi: false, erreur: '', reussie: h('restauration_reussie', { numero: v.numero }) });
      charger();
    } catch (err) {
      const lifted = liftedRestrictions(err);
      if (lifted) {
        setRestauration({ envoi: false, erreur: '', reussie: '', lifted });
        return;
      }
      const erreur = statutErreur(err) === 409 && !cleErreurServeur(err) ? h('restauration_en_cours') : messageErreur(t, err, 'restauration_erreur');
      setRestauration({ envoi: false, erreur, reussie: '' });
    }
  };

  const comparer = (v) => onChoisir({ id: v.id, numero: v.numero, libelle: v.libelle || '', vueInitiale: 'comparer' });

  return (
    <div className="fl-hist-versions">
      <form className="fl-hist-creation" onSubmit={creer}>
        <input
          className="fl-hist-saisie"
          type="text"
          aria-label={h('nom_version')}
          placeholder={h('nom_version')}
          maxLength={120}
          value={libelle}
          onChange={(e) => setLibelle(e.target.value)}
        />
        <button type="submit" className="fl-redac-action fl-redac-action-primaire" disabled={creation.envoi}>{h('creer_version')}</button>
      </form>
      {creation.erreur && <p className="fl-hist-erreur fl-hist-marge" role="alert">{creation.erreur}</p>}
      <div className="fl-hist-defilant">
        {restauration.reussie && <p className="fl-hist-etat" role="status">{restauration.reussie}</p>}
        {etat.statut === 'chargement' && <p className="fl-hist-etat" role="status">{h('chargement')}</p>}
        {etat.statut === 'erreur' && (
          <p className="fl-hist-erreur" role="alert">
            {etat.erreur}
            {' '}
            <button type="button" className="fl-redac-action" onClick={charger}>{h('reessayer')}</button>
          </p>
        )}
        {etat.statut === 'ok' && etat.versions.length === 0 && <p className="fl-hist-etat">{h('aucune_version')}</p>}
        {etat.versions.length > 0 && (
          <ul className="fl-hist-liste">
            {etat.versions.map((v) => (
              <Ligne
                key={v.id}
                v={v}
                verif={verifs[v.id]}
                confirmation={confirmation === v.id}
                restauration={restauration}
                onComparer={comparer}
                onVerifier={verifier}
                onOuvrirConfirmation={ouvrirConfirmation}
                onFermer={() => setConfirmation(null)}
                onRestaurer={restaurer}
              />
            ))}
          </ul>
        )}
        {etat.curseur && (
          <button type="button" className="fl-redac-action fl-hist-suite" onClick={chargerSuite} disabled={suiteEnCours}>
            {suiteEnCours ? h('chargement') : h('charger_suite')}
          </button>
        )}
      </div>
    </div>
  );
}
