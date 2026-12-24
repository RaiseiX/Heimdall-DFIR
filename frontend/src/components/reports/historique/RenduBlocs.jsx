import { useTranslation } from 'react-i18next';
import { lienSur } from '../../../utils/safeUrl';
import { useSectionLabel } from '../sections/sectionTitles';
import { restrictionLabel } from '../collab/restriction.js';
import '../editor/mention.css';
import '../editor/restriction.css';

const REL = 'noopener noreferrer nofollow';
const PROFONDEUR_MAX = 24;

const porte = (marques, nom) => marques && typeof marques === 'object'
  && Object.prototype.hasOwnProperty.call(marques, nom) && marques[nom] !== null && marques[nom] !== undefined && marques[nom] !== false;

function Texte({ noeud }) {
  const marques = noeud.m && typeof noeud.m === 'object' ? noeud.m : {};
  let contenu = String(noeud.t);
  if (porte(marques, 'code')) contenu = <code>{contenu}</code>;
  if (porte(marques, 'bold')) contenu = <strong>{contenu}</strong>;
  if (porte(marques, 'italic')) contenu = <em>{contenu}</em>;
  if (porte(marques, 'strike')) contenu = <s>{contenu}</s>;
  if (porte(marques, 'ia')) contenu = <span className="fl-ia-non-validee">{contenu}</span>;
  const href = porte(marques, 'link') && marques.link && typeof marques.link === 'object' ? lienSur(marques.link.href) : null;
  if (href) {
    const externe = /^https?:/i.test(href);
    return <a href={href} rel={REL} target={externe ? '_blank' : undefined}>{contenu}</a>;
  }
  return contenu;
}

function Enfants({ noeuds, profondeur }) {
  const liste = Array.isArray(noeuds) ? noeuds : [];
  return liste.map((n, i) => <Noeud key={i} noeud={n} profondeur={profondeur + 1} />);
}

function niveau(noeud) {
  const n = Number(noeud.a && noeud.a.level);
  return Number.isInteger(n) && n >= 1 && n <= 3 ? n : 1;
}

function RestrictedBlock({ attrs, children }) {
  const { t } = useTranslation();
  return (
    <div className="fl-restricted-passage">
      <p className="fl-restricted-passage-label">{t('casedetail.redaction.restriction.passage_label', { list: restrictionLabel(t, attrs || {}) })}</p>
      {children}
    </div>
  );
}

function CalloutBlock({ attrs, children }) {
  return (
    <div className="fl-callout" data-tone={attrs && attrs.tone}>
      {attrs && attrs.title && <p className="fl-callout-title">{attrs.title}</p>}
      {children}
    </div>
  );
}

function Noeud({ noeud, profondeur }) {
  if (!noeud || typeof noeud !== 'object' || profondeur > PROFONDEUR_MAX) return null;
  if (typeof noeud.t === 'string') return <Texte noeud={noeud} />;
  const enfants = <Enfants noeuds={noeud.c} profondeur={profondeur} />;
  switch (noeud.n) {
    case 'restrictedPassage': return <RestrictedBlock attrs={noeud.a}>{enfants}</RestrictedBlock>;
    case 'callout': return <CalloutBlock attrs={noeud.a}>{enfants}</CalloutBlock>;
    case 'paragraph': return <p>{enfants}</p>;
    case 'heading': {
      const Titre = `h${3 + niveau(noeud)}`;
      return <Titre>{enfants}</Titre>;
    }
    case 'bulletList': case 'taskList': return <ul>{enfants}</ul>;
    case 'orderedList': return <ol>{enfants}</ol>;
    case 'listItem': return <li>{enfants}</li>;
    case 'taskItem': return <li><input type="checkbox" checked={Boolean(noeud.a && noeud.a.checked)} disabled readOnly /> {enfants}</li>;
    case 'blockquote': return <blockquote>{enfants}</blockquote>;
    case 'codeBlock': return <pre><code>{enfants}</code></pre>;
    case 'horizontalRule': return <hr />;
    case 'hardBreak': return <br />;
    case 'mention': {
      const libelle = noeud.a && typeof noeud.a.libelle === 'string' ? noeud.a.libelle : '';
      return libelle ? <span className="fl-mention-rendu">{libelle}</span> : null;
    }
    case 'table': return <table><tbody>{enfants}</tbody></table>;
    case 'tableRow': return <tr>{enfants}</tr>;
    case 'tableHeader': return <th>{enfants}</th>;
    case 'tableCell': return <td>{enfants}</td>;
    default: return <div>{enfants}</div>;
  }
}

export default function RenduBlocs({ contenu }) {
  const { t } = useTranslation();
  const k = (cle, o) => t(`casedetail.redaction.${cle}`, o);
  const sectionLabel = useSectionLabel();
  const sections = contenu && Array.isArray(contenu.sections) ? contenu.sections : [];
  const meta = (contenu && contenu.meta) || {};
  const tlp = meta.tlp ? restrictionLabel(t, { tlp: meta.tlp }) : '';
  return (
    <div className="fl-hist-contenu">
      {tlp && <p className="fl-restricted-passage-label">{k('restriction.report_tlp_value', { value: tlp })}</p>}
      {sections.map((entree, i) => {
        const cle = Array.isArray(entree) ? entree[0] : null;
        const noeuds = Array.isArray(entree) ? entree[1] : null;
        if (typeof cle !== 'string' || !Array.isArray(noeuds) || noeuds.length === 0) return null;
        return (
          <section key={cle + i} className="fl-hist-section">
            <h3>{sectionLabel(cle, meta.section_titles)}</h3>
            {meta.audiences && meta.audiences[cle] && <p className="fl-restricted-passage-label">{k('restriction.audiences_value', { value: restrictionLabel(t, { audiences: meta.audiences[cle] }) })}</p>}
            <Enfants noeuds={noeuds} profondeur={0} />
          </section>
        );
      })}
    </div>
  );
}
