import { useEffect, useId, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { useSectionLabel } from '../sections/sectionTitles';
import './relecture.css';

export const LIGNES_MAX = 20;

export default function ExportRelecture({ remarques, onRevenir, onAnnuler, onExporter }) {
  const { t } = useTranslation();
  const k = (cle, o) => t(`casedetail.redaction.${cle}`, o);
  const sectionLabel = useSectionLabel();
  const ke = (cle, o) => t(`casedetail.redaction.relecture.export.${cle}`, o);
  const identifiant = useId();
  const racine = useRef(null);
  const principal = useRef(null);
  const annuler = useRef(onAnnuler);
  annuler.current = onAnnuler;

  useEffect(() => {
    const origine = document.activeElement;
    if (principal.current) principal.current.focus();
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
    const boutons = [...racine.current.querySelectorAll('button:not(:disabled)')];
    if (!boutons.length) return;
    const premier = boutons[0];
    const dernier = boutons[boutons.length - 1];
    if (e.shiftKey && document.activeElement === premier) {
      e.preventDefault();
      dernier.focus();
    } else if (!e.shiftKey && document.activeElement === dernier) {
      e.preventDefault();
      premier.focus();
    }
  };

  const visibles = remarques.slice(0, LIGNES_MAX);
  const autres = remarques.length - visibles.length;

  return (
    <div className="fl-modal-overlay">
      <div
        ref={racine}
        className="fl-modal fl-export-relecture"
        role="dialog"
        aria-modal="true"
        aria-labelledby={`${identifiant}-titre`}
        aria-describedby={`${identifiant}-aide`}
        onKeyDown={circuler}
      >
        <h2 className="fl-modal-header fl-export-titre" id={`${identifiant}-titre`}>{ke('titre')}</h2>
        <div className="fl-modal-body">
          <p className="fl-export-compte">{ke('restantes', { count: remarques.length })}</p>
          <p className="fl-export-aide" id={`${identifiant}-aide`}>{ke('aide')}</p>
          <ul className="fl-export-liste" aria-label={ke('liste')}>
            {visibles.map((r) => (
              <li key={r.empreinte} className="fl-export-ligne">
                <span className="fl-export-regle">{t(`casedetail.redaction.relecture.regle_${r.regle}`)}</span>
                <span className="fl-export-section">{sectionLabel(r.section)}</span>
              </li>
            ))}
          </ul>
          {autres > 0 && <p className="fl-export-autres">{ke('autres', { count: autres })}</p>}
        </div>
        <div className="fl-modal-footer fl-export-actions">
          <button type="button" className="fl-redac-action" onClick={onRevenir}>{ke('revenir')}</button>
          <button type="button" className="fl-redac-action" onClick={onAnnuler}>{ke('annuler')}</button>
          <button type="button" className="fl-redac-action fl-redac-action-primaire" ref={principal} onClick={onExporter}>{ke('exporter')}</button>
        </div>
      </div>
    </div>
  );
}
