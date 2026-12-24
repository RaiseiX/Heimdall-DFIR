import { useEffect, useId, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useSectionLabel } from './sections/sectionTitles';
import { isTargeted, targetLabel } from './exportTarget';
import './VerificationFinale.css';

export const COHERENCE_LIGNES_MAX = 20;

const FOCALISABLES = 'button:not(:disabled), input:not(:disabled)';

function Groupe({ titre, lignes, autres, tk }) {
  if (lignes.length === 0 && autres <= 0) return null;
  return (
    <section className="fl-verification-groupe">
      <h3 className="fl-verification-groupe-titre">{titre}</h3>
      <ul className="fl-export-liste">
        {lignes.map((l) => (
          <li key={l.cle} className="fl-export-ligne">
            <span className="fl-export-regle">{l.principal}</span>
            <span className="fl-export-section">{l.secondaire}</span>
          </li>
        ))}
      </ul>
      {autres > 0 && <p className="fl-export-autres">{tk('autres', { count: autres })}</p>}
    </section>
  );
}

export default function VerificationFinale({
  resume, remarques = [], changement = false, libelleSection = null, onAnnuler, onExporter, target = null,
}) {
  const { t } = useTranslation();
  const k = (cle, o) => t(`casedetail.redaction.${cle}`, o);
  const sectionLabel = useSectionLabel();
  const tk = (cle, o) => t(`casedetail.redaction.verification.${cle}`, o);
  const libelle = libelleSection || sectionLabel;
  const identifiant = useId();
  const racine = useRef(null);
  const case_ = useRef(null);
  const annuler = useRef(onAnnuler);
  annuler.current = onAnnuler;
  const [confirme, setConfirme] = useState(false);
  const [detail, setDetail] = useState(false);

  useEffect(() => {
    const origine = document.activeElement;
    if (case_.current) case_.current.focus();
    const surTouche = (e) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        annuler.current();
      }
    };
    document.addEventListener('keydown', surTouche);
    return () => {
      document.removeEventListener('keydown', surTouche);
      if (origine && typeof origine.focus === 'function' && document.contains(origine)) origine.focus();
    };
  }, []);

  const circuler = (e) => {
    if (e.key !== 'Tab' || !racine.current) return;
    const cibles = [...racine.current.querySelectorAll(FOCALISABLES)];
    if (!cibles.length) return;
    const premier = cibles[0];
    const dernier = cibles[cibles.length - 1];
    if (e.shiftKey && document.activeElement === premier) {
      e.preventDefault();
      dernier.focus();
    } else if (!e.shiftKey && document.activeElement === dernier) {
      e.preventDefault();
      premier.focus();
    }
  };

  const liens = resume.liens.a_reverifier + resume.liens.introuvables + resume.liens.supprimees;
  const ia = resume.ia_non_validee;
  const suggestions = resume.suggestions_en_attente || 0;
  const commentaires = resume.commentaires_non_resolus || 0;
  const bloque = ia.length > 0 || suggestions > 0;
  const couverture = resume.couverture.ecartes > 0
    ? tk('couverture_valeur', { n: resume.couverture.non_couverts, count: resume.couverture.ecartes })
    : String(resume.couverture.non_couverts);
  const lignes = [
    ['liens', tk('liens'), String(liens)],
    ['non_sources', tk('non_sources'), String(resume.non_sources.n)],
    ['coherence', tk('coherence'), String(remarques.length)],
    ['couverture', tk('couverture'), couverture],
    ['ia', tk('ia'), String(ia.length)],
  ];
  const pieces = resume.pieces_non_numerotees || 0;
  if (pieces > 0) lignes.splice(4, 0, ['pieces', tk('pieces'), String(pieces)]);
  if (commentaires > 0) lignes.push(['commentaires', tk('commentaires'), String(commentaires)]);
  if (suggestions > 0) lignes.push(['suggestions', tk('suggestions'), String(suggestions)]);

  const lignesLiens = resume.liens.items.map((i) => ({
    cle: `${i.t}:${i.id}`,
    principal: i.libelle || i.id,
    secondaire: tk(`statut_${i.statut}`),
  }));
  const lignesNonSources = resume.non_sources.items.map((i, n) => ({
    cle: `${i.section}:${n}`,
    principal: i.extrait,
    secondaire: libelle(i.section),
  }));
  const lignesCoherence = remarques.slice(0, COHERENCE_LIGNES_MAX).map((r) => ({
    cle: r.empreinte,
    principal: t(`casedetail.redaction.relecture.regle_${r.regle}`),
    secondaire: libelle(r.section),
  }));
  const lignesCouverture = resume.couverture.items.map((i) => ({
    cle: `${i.type}:${i.id}`,
    principal: `${k(`couverture.type_${i.type}`)} · ${i.libelle || i.id}`,
    secondaire: tk(`statut_${i.statut}`),
  }));

  return (
    <div className="fl-modal-overlay">
      <div
        ref={racine}
        className="fl-modal fl-export-relecture fl-verification"
        role="dialog"
        aria-modal="true"
        aria-labelledby={`${identifiant}-titre`}
        aria-describedby={`${identifiant}-aide`}
        onKeyDown={circuler}
      >
        <h2 className="fl-modal-header fl-export-titre" id={`${identifiant}-titre`}>{tk('titre')}</h2>
        <div className="fl-modal-body">
          <p className="fl-export-aide" id={`${identifiant}-aide`}>{tk('aide')}</p>
          {isTargeted(target) && <p className="fl-export-aide">{targetLabel(t, target)}</p>}
          {changement && <p className="fl-verification-changement" role="status">{tk('changement')}</p>}
          <ul className="fl-export-liste fl-verification-compteurs">
            {lignes.map(([cle, libelleLigne, valeur]) => (
              <li key={cle} className="fl-export-ligne" data-verification-ligne={cle}>
                <span className="fl-export-regle">{libelleLigne}</span>
                <span className="fl-verification-valeur">{valeur}</span>
              </li>
            ))}
          </ul>
          {resume.couverture.tronque && <p className="fl-verification-partielle" data-verification-partielle>{tk('couverture_partielle')}</p>}
          {suggestions > 0 && <p className="fl-verification-bloquant" role="alert">{tk('suggestions_bloquent')}</p>}
          {ia.length > 0 && (
            <p className="fl-verification-bloquant" role="alert">
              {t('casedetail.report_diffusion.passages_ia_non_valides', { sections: ia.map(libelle).join(', ') })}
            </p>
          )}
          <label className="fl-verification-confirmation">
            <input ref={case_} type="checkbox" checked={confirme} onChange={(e) => setConfirme(e.target.checked)} />
            <span>{tk('confirmation')}</span>
          </label>
          {detail && (
            <div className="fl-verification-detail" data-verification-detail aria-label={tk('liste')}>
              <Groupe titre={tk('liens')} lignes={lignesLiens} autres={liens - lignesLiens.length} tk={tk} />
              <Groupe titre={tk('non_sources')} lignes={lignesNonSources} autres={resume.non_sources.n - lignesNonSources.length} tk={tk} />
              <Groupe titre={tk('coherence')} lignes={lignesCoherence} autres={remarques.length - lignesCoherence.length} tk={tk} />
              <Groupe titre={tk('couverture')} lignes={lignesCouverture} autres={resume.couverture.non_couverts - lignesCouverture.length} tk={tk} />
            </div>
          )}
        </div>
        <div className="fl-modal-footer fl-export-actions fl-verification-actions">
          <button type="button" className="fl-redac-action" aria-expanded={detail ? 'true' : 'false'} onClick={() => setDetail((d) => !d)}>
            {detail ? tk('masquer_detail') : tk('detail')}
          </button>
          <span className="fl-verification-decision">
            <button type="button" className="fl-redac-action" onClick={onAnnuler}>{tk('annuler')}</button>
            <button type="button" className="fl-redac-action fl-redac-action-primaire" disabled={!confirme || bloque} onClick={onExporter}>{tk('exporter')}</button>
          </span>
        </div>
      </div>
    </div>
  );
}
