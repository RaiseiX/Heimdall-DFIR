import { useTranslation } from 'react-i18next';
import { reportsAPI } from '../../../utils/api';
import { libelleSection } from '../editor/sections';
import { libelleRepere } from '../editor/repere';
import { useChargement } from './useChargement';
import EtatChargement, { erreurVue } from './EtatChargement';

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

function Resume({ resume }) {
  const { t } = useTranslation();
  const h = (cle, o) => t(`casedetail.redaction.historique.${cle}`, o);
  const parties = [];
  if (resume.ajoutes > 0) parties.push(h('resume_ajoutes', { count: resume.ajoutes }));
  if (resume.supprimes > 0) parties.push(h('resume_supprimes', { count: resume.supprimes }));
  if (resume.modifies > 0) parties.push(h('resume_modifies', { count: resume.modifies }));
  if (resume.remplaces > 0) parties.push(h('resume_remplaces', { count: resume.remplaces }));
  if (parties.length === 0) return <p className="fl-hist-resume">{h('aucune_difference')}</p>;
  parties.push(h('resume_reste'));
  return <p className="fl-hist-resume">{parties.join(' · ')}</p>;
}

export default function VueComparaison({ caseId, de }) {
  const { t } = useTranslation();
  const h = (cle) => t(`casedetail.redaction.historique.${cle}`);
  const k = (cle, o) => t(`casedetail.redaction.${cle}`, o);
  const etat = useChargement(
    () => (de && de !== 'courant' ? reportsAPI.comparerVersions(caseId, de, 'courant').then((r) => r.data) : null),
    [caseId, de],
  );
  if (etat.statut === 'vide') return <p className="fl-hist-etat">{h('choisir_comparaison')}</p>;
  if (etat.statut !== 'ok') {
    return <EtatChargement etat={etat} erreur={erreurVue(h, etat)} />;
  }
  const donnees = etat.donnees || {};
  const resume = donnees.resume || { ajoutes: 0, supprimes: 0, modifies: 0, remplaces: 0 };
  const sections = (Array.isArray(donnees.sections) ? donnees.sections : []).filter((s) => s.modifie);
  return (
    <div className="fl-hist-comparaison">
      {donnees.tronque && <p className="fl-hist-pied" role="status">{h('tronque')}</p>}
      <Resume resume={resume} />
      {sections.map((s) => (
        <section key={s.cle} className="fl-hist-section">
          <h3>{libelleSection(k, s.cle)}</h3>
          {(Array.isArray(s.unites) ? s.unites : []).map((u, i) => <Unite key={i} u={u} />)}
        </section>
      ))}
    </div>
  );
}
