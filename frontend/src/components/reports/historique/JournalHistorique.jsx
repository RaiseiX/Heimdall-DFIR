import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { reportsAPI } from '../../../utils/api';
import { SECTIONS_EDITEUR } from '../editor/sections';
import { useSectionLabel } from '../sections/sectionTitles';
import { NATURES_JOURNAL, NATURES_AVEC_SECTIONS, JOUR_MS, formaterPlage, messageErreur } from './formats';

const FILTRES_VIDES = { utilisateur: '', section: '', action: '', periode: '' };

function construireParams(filtres) {
  const params = {};
  if (filtres.utilisateur) params.utilisateur = filtres.utilisateur;
  if (filtres.section) params.section = filtres.section;
  if (filtres.action) params.action = filtres.action;
  if (filtres.periode) params.depuis = new Date(Date.now() - Number(filtres.periode) * JOUR_MS).toISOString();
  return params;
}

function Filtre({ nom, valeur, onChange, options, tous }) {
  return (
    <select className="fl-hist-filtre" aria-label={nom} value={valeur} onChange={(e) => onChange(e.target.value)}>
      <option value="">{tous}</option>
      {options.map(([v, libelle]) => <option key={v} value={v}>{libelle}</option>)}
    </select>
  );
}

function Entree({ entree, onChoisir }) {
  const { t, i18n } = useTranslation();
  const h = (cle, o) => t(`casedetail.redaction.historique.${cle}`, o);
  const k = (cle, o) => t(`casedetail.redaction.${cle}`, o);
  const sectionLabel = useSectionLabel();
  const sections = (Array.isArray(entree.sections) ? entree.sections : []).map((s) => sectionLabel(s)).join(', ');
  const ajoutes = Number(entree.car_ajoutes) || 0;
  const supprimes = Number(entree.car_supprimes) || 0;
  const validation = entree.nature === 'validation_ia';
  const valides = validation ? (ajoutes > 0 ? ajoutes : supprimes) : 0;
  let verbe = NATURES_JOURNAL.includes(entree.nature) ? h(`journal_${entree.nature}`) : h('journal_autre');
  if (valides > 0) verbe = h('journal_validation_ia_car', { count: valides });
  const dansLeVerbe = NATURES_AVEC_SECTIONS.has(entree.nature) && sections;
  const quoi = dansLeVerbe ? `${verbe} ${sections}` : verbe;
  const details = [];
  if (!dansLeVerbe && sections) details.push(sections);
  if (!validation) {
    if (ajoutes > 0 && supprimes > 0) details.push(h('detail_caracteres', { ajoutes, supprimes }));
    else if (ajoutes > 0) details.push(h('detail_ajoutes', { count: ajoutes }));
    else if (supprimes > 0) details.push(h('detail_supprimes', { count: supprimes }));
  }
  if (Number(entree.nb_updates) > 1) details.push(h('detail_frappes', { count: Number(entree.nb_updates) }));
  const quand = formaterPlage(entree.debut_at, entree.fin_at, i18n.language);
  const nom = entree.utilisateur && entree.utilisateur.nom ? entree.utilisateur.nom : h('utilisateur_inconnu');
  return (
    <li className="fl-hist-entree">
      <div className="fl-hist-ligne">
        <span><span className="fl-hist-qui">{nom}</span> <span className="fl-hist-quoi">{quoi}</span></span>
        <time className="fl-hist-quand" dateTime={entree.debut_at}>{quand}</time>
      </div>
      <div className="fl-hist-detail">
        {details.join(' · ')}
        {details.length > 0 ? ' · ' : ''}
        <button
          type="button"
          className="fl-redac-action fl-hist-lien"
          data-rejeu={entree.seq_fin}
          aria-label={`${h('voir_etat')}, ${quand}`}
          onClick={() => onChoisir({ id: 'rejeu', rejeuSeq: String(entree.seq_fin), vueInitiale: 'contenu' })}
        >
          {h('voir_etat')}
        </button>
      </div>
    </li>
  );
}

export default function JournalHistorique({ caseId, live, onChoisir }) {
  const { t } = useTranslation();
  const h = (cle, o) => t(`casedetail.redaction.historique.${cle}`, o);
  const k = (cle, o) => t(`casedetail.redaction.${cle}`, o);
  const sectionLabel = useSectionLabel();
  const [filtres, setFiltres] = useState(FILTRES_VIDES);
  const [etat, setEtat] = useState({ statut: 'chargement', entrees: [], curseur: null, erreur: '' });
  const [auteurs, setAuteurs] = useState(() => new Map());
  const [suiteEnCours, setSuiteEnCours] = useState(false);
  const generation = useRef(0);
  const params = useMemo(() => filtres, [filtres]);

  const retenirAuteurs = useCallback((entrees) => {
    setAuteurs((avant) => {
      let suivant = avant;
      for (const e of entrees) {
        const u = e.utilisateur;
        if (u && u.id && !suivant.has(u.id)) {
          if (suivant === avant) suivant = new Map(avant);
          suivant.set(u.id, u.nom);
        }
      }
      return suivant;
    });
  }, []);

  const charger = useCallback(async () => {
    generation.current += 1;
    const ma = generation.current;
    setEtat((e) => ({ ...e, statut: e.entrees.length > 0 ? 'ok' : 'chargement', erreur: '' }));
    try {
      const { data } = await reportsAPI.historique(caseId, construireParams(params));
      if (ma !== generation.current) return;
      const entrees = Array.isArray(data && data.entrees) ? data.entrees : [];
      retenirAuteurs(entrees);
      setEtat({ statut: 'ok', entrees, curseur: (data && data.curseur_suivant) || null, erreur: '' });
    } catch (err) {
      if (ma !== generation.current) return;
      setEtat((e) => ({ ...e, statut: 'erreur', erreur: messageErreur(t, err, 'erreur_journal') }));
    }
  }, [caseId, params, retenirAuteurs, t]);

  useEffect(() => {
    charger();
    return () => { generation.current += 1; };
  }, [charger, live.historique]);

  const chargerSuite = async () => {
    const ma = generation.current;
    setSuiteEnCours(true);
    try {
      const { data } = await reportsAPI.historique(caseId, { ...construireParams(params), curseur: etat.curseur });
      if (ma !== generation.current) return;
      const entrees = Array.isArray(data && data.entrees) ? data.entrees : [];
      retenirAuteurs(entrees);
      setEtat((e) => ({ statut: 'ok', entrees: [...e.entrees, ...entrees], curseur: (data && data.curseur_suivant) || null, erreur: '' }));
    } catch (err) {
      if (ma !== generation.current) return;
      setEtat((e) => ({ ...e, statut: 'erreur', erreur: messageErreur(t, err, 'erreur_journal') }));
    } finally {
      setSuiteEnCours(false);
    }
  };

  const maj = (cle) => (valeur) => setFiltres((f) => ({ ...f, [cle]: valeur }));

  return (
    <div className="fl-hist-journal">
      <div className="fl-hist-filtres" role="group" aria-label={h('filtres')}>
        <Filtre nom={h('filtre_utilisateur')} valeur={filtres.utilisateur} onChange={maj('utilisateur')} tous={h('tous_utilisateurs')} options={[...auteurs.entries()]} />
        <Filtre nom={h('filtre_section')} valeur={filtres.section} onChange={maj('section')} tous={h('toutes_sections')} options={[...SECTIONS_EDITEUR, ...sectionLabel.extraKeys].map((s) => [s, sectionLabel(s)])} />
        <Filtre nom={h('filtre_action')} valeur={filtres.action} onChange={maj('action')} tous={h('toutes_actions')} options={NATURES_JOURNAL.map((n) => [n, h(`action_${n}`)])} />
        <Filtre nom={h('filtre_periode')} valeur={filtres.periode} onChange={maj('periode')} tous={h('periode_tout')} options={[['1', h('periode_jour')], ['7', h('periode_semaine')], ['30', h('periode_mois')]]} />
      </div>
      <div className="fl-hist-defilant">
        {etat.statut === 'chargement' && <p className="fl-hist-etat" role="status">{h('chargement')}</p>}
        {etat.erreur && (
          <p className="fl-hist-erreur" role="alert">
            {etat.erreur}
            {' '}
            <button type="button" className="fl-redac-action" onClick={charger}>{h('reessayer')}</button>
          </p>
        )}
        {etat.statut === 'ok' && etat.entrees.length === 0 && <p className="fl-hist-etat">{h('aucune_entree')}</p>}
        {etat.entrees.length > 0 && (
          <ul className="fl-hist-liste">
            {etat.entrees.map((e) => <Entree key={`${e.seq_debut}-${e.seq_fin}`} entree={e} onChoisir={onChoisir} />)}
          </ul>
        )}
        {etat.curseur && (
          <button type="button" className="fl-redac-action fl-hist-suite" onClick={chargerSuite} disabled={suiteEnCours}>
            {suiteEnCours ? h('chargement') : h('charger_suite')}
          </button>
        )}
      </div>
      <p className="fl-hist-pied">{h('journal_immuable')}</p>
    </div>
  );
}
