import { Fragment } from 'react';
import { useTranslation } from 'react-i18next';
import { reportsAPI } from '../../../utils/api';
import { useSectionLabel } from '../sections/sectionTitles';
import { libelleRepere } from '../editor/repere';
import { restrictionLabel } from '../collab/restriction.js';
import '../editor/restriction.css';
import { useChargement } from './useChargement';
import EtatChargement, { erreurVue } from './EtatChargement';
import { MARGIN_SIDES } from '../page/pageMargins';

const MARQUES = { identique: '', ajoute: '+', supprime: '−', modifie: '~' };

function Repere({ statut, nom }) {
  const { t } = useTranslation();
  const marque = MARQUES[statut];
  if (!marque) return <span className="fl-hist-repere" />;
  return (
    <span className="fl-hist-repere">
      <span aria-hidden="true" data-marque={statut}>{marque}</span>
      <span className="sr-only">{t(`casedetail.redaction.historique.marque_${nom || statut}`)}</span>
    </span>
  );
}

function Ligne({ statut, nom, children }) {
  return (
    <div className={`fl-hist-bloc fl-hist-bloc-${statut}`}>
      <Repere statut={statut} nom={nom} />
      <div className="fl-hist-bloc-texte">{children}</div>
    </div>
  );
}

function Mots({ mots }) {
  return mots.map((m, i) => {
    if (m.op === '+') return <ins key={i}>{m.texte}</ins>;
    if (m.op === '-') return <del key={i}>{m.texte}</del>;
    return <span key={i}>{m.texte}</span>;
  });
}

function ChangementRepere({ repere }) {
  const { t } = useTranslation();
  const h = (cle) => t(`casedetail.redaction.historique.${cle}`);
  const e = libelleRepere((cle) => t(`casedetail.redaction.editeur.${cle}`));
  const nom = (r) => e(r && r.nature, r && r.confiance) || t('casedetail.redaction.editeur.nature_aucun');
  return <span className="fl-hist-format"> ({h('repere_modifie')} : {nom(repere.avant)} → {nom(repere.apres)})</span>;
}

function Unite({ u }) {
  const { t } = useTranslation();
  const h = (cle) => t(`casedetail.redaction.historique.${cle}`);
  switch (u.statut) {
    case 'ajoute': return <Ligne statut="ajoute"><ins>{u.texte}</ins></Ligne>;
    case 'supprime': return <Ligne statut="supprime"><del>{u.texte}</del></Ligne>;
    case 'remplace':
      return (
        <>
          <Ligne statut="supprime" nom="remplace"><del>{u.avant}</del></Ligne>
          <Ligne statut="ajoute" nom="remplace"><ins>{u.apres}</ins></Ligne>
        </>
      );
    case 'modifie':
      return (
        <Ligne statut="modifie">
          {Array.isArray(u.mots) && u.mots.length > 0 ? <Mots mots={u.mots} /> : u.apres}
          {u.repere && <ChangementRepere repere={u.repere} />}
          {u.format && !u.repere && <span className="fl-hist-format"> ({h('format_modifie')})</span>}
        </Ligne>
      );
    default: return <Ligne statut="identique">{u.texte}</Ligne>;
  }
}

const sameRestriction = (a, b) => JSON.stringify(a ?? null) === JSON.stringify(b ?? null);

function RestrictionNote({ change, previous }) {
  const { t } = useTranslation();
  if (!change) return null;
  const k = (key, o) => t(`casedetail.redaction.restriction.${key}`, o);
  const label = (r) => (r ? restrictionLabel(t, r) : k('none'));
  if (!sameRestriction(change.before, change.after)) {
    return <p className="fl-restricted-passage-label">{k('change', { before: label(change.before), after: label(change.after) })}</p>;
  }
  if (previous && sameRestriction(previous.after, change.after)) return null;
  return <p className="fl-restricted-passage-label">{k('passage_label', { list: label(change.after) })}</p>;
}

function MetaChange({ change, name, empty }) {
  const { t } = useTranslation();
  if (!change) return null;
  const label = (value) => (value ? restrictionLabel(t, { [name]: value }) : empty);
  return (
    <p className="fl-restricted-passage-label">
      {t(`casedetail.redaction.restriction.${name === 'tlp' ? 'report_tlp_value' : 'audiences_value'}`, { value: `${label(change.before)} → ${label(change.after)}` })}
    </p>
  );
}

function MarginsChange({ change }) {
  const { t } = useTranslation();
  if (!change) return null;
  const k = (key, o) => t(`casedetail.redaction.page.${key}`, o);
  const label = (margins) => MARGIN_SIDES.filter((side) => margins && Number.isFinite(margins[side]))
    .map((side) => `${k(`side_${side}`)} ${k('value', { value: margins[side] })}`).join(', ') || k('history_template');
  return <p className="fl-restricted-passage-label">{k('history', { before: label(change.before), after: label(change.after) })}</p>;
}

function TextChange({ name, before, after }) {
  const { t } = useTranslation();
  return <p className="fl-restricted-passage-label">{t(`casedetail.redaction.sections.${name}`, { before, after })}</p>;
}

function Resume({ resume, restrictionOnly }) {
  const { t } = useTranslation();
  const h = (cle, o) => t(`casedetail.redaction.historique.${cle}`, o);
  const parties = [];
  if (resume.ajoutes > 0) parties.push(h('resume_ajoutes', { count: resume.ajoutes }));
  if (resume.supprimes > 0) parties.push(h('resume_supprimes', { count: resume.supprimes }));
  if (resume.modifies > 0) parties.push(h('resume_modifies', { count: resume.modifies }));
  if (resume.remplaces > 0) parties.push(h('resume_remplaces', { count: resume.remplaces }));
  if (parties.length === 0 && restrictionOnly) return null;
  if (parties.length === 0) return <p className="fl-hist-resume">{h('aucune_difference')}</p>;
  parties.push(h('resume_reste'));
  return <p className="fl-hist-resume">{parties.join(' · ')}</p>;
}

export default function VueComparaison({ caseId, de }) {
  const { t } = useTranslation();
  const h = (cle) => t(`casedetail.redaction.historique.${cle}`);
  const k = (cle, o) => t(`casedetail.redaction.${cle}`, o);
  const sectionLabel = useSectionLabel();
  const etat = useChargement(
    () => (de && de !== 'courant' ? reportsAPI.comparerVersions(caseId, de, 'courant').then((r) => r.data) : null),
    [caseId, de],
  );
  if (etat.statut === 'vide') return <p className="fl-hist-etat">{h('choisir_comparaison')}</p>;
  if (etat.statut !== 'ok') {
    return <EtatChargement etat={etat} erreur={erreurVue(h, etat)} />;
  }
  const donnees = etat.donnees || {};
  const orderLabel = (order) => (order ? order.split(',').map((key) => sectionLabel(key)).join(', ') : k('sections.default_order'));
  const resume = donnees.resume || { ajoutes: 0, supprimes: 0, modifies: 0, remplaces: 0 };
  const sections = (Array.isArray(donnees.sections) ? donnees.sections : []).filter((s) => s.modifie);
  return (
    <div className="fl-hist-comparaison">
      {donnees.tronque && <p className="fl-hist-pied" role="status">{h('tronque')}</p>}
      <Resume resume={resume} restrictionOnly={Boolean(donnees.tlp) || Boolean(donnees.page_margins) || Boolean(donnees.section_order) || sections.some((s) => s.audiences || s.title || (s.unites || []).some((u) => u.restriction && !sameRestriction(u.restriction.before, u.restriction.after)))} />
      <MetaChange change={donnees.tlp} name="tlp" empty={k('restriction.tlp_none')} />
      <MarginsChange change={donnees.page_margins} />
      {donnees.section_order && <TextChange name="order_change" before={orderLabel(donnees.section_order.before)} after={orderLabel(donnees.section_order.after)} />}
      {sections.map((s) => (
        <section key={s.cle} className="fl-hist-section">
          <h3>{sectionLabel(s.cle, s.title ? { [s.cle]: s.title.after || s.title.before } : null)}</h3>
          {s.title && <TextChange name="title_change" before={s.title.before || k('sections.no_title')} after={s.title.after || k('sections.no_title')} />}
          <MetaChange change={s.audiences} name="audiences" empty={k('restriction.all_audiences')} />
          {(Array.isArray(s.unites) ? s.unites : []).map((u, i) => (
            <Fragment key={i}>
              <RestrictionNote change={u.restriction} previous={s.unites[i - 1]?.restriction} />
              <Unite u={u} />
            </Fragment>
          ))}
        </section>
      ))}
    </div>
  );
}
