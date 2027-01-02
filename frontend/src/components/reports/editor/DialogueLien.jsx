import { useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { newReportLink } from '../../../utils/safeUrl';

export default function DialogueLien({ valeur = '', lienActif = false, ancre = null, onValider, onAnnuler, onRetirer }) {
  const { t } = useTranslation();
  const k = (cle) => t(`casedetail.redaction.editeur.${cle}`);
  const id = useId();
  const [saisie, setSaisie] = useState(valeur);
  const ref = useRef(null);
  const champ = useRef(null);

  const adresse = saisie.trim();
  const sure = adresse ? newReportLink(adresse) : null;
  const refusee = adresse !== '' && sure === null;

  useEffect(() => {
    if (!champ.current) return;
    champ.current.focus();
    champ.current.select();
  }, []);

  useLayoutEffect(() => {
    const el = ref.current;
    if (!el || !ancre || !ancre.getBoundingClientRect) return;
    const r = ancre.getBoundingClientRect();
    el.style.top = `${r.bottom + 8}px`;
    el.style.left = `${Math.max(8, Math.min(r.left, window.innerWidth - el.offsetWidth - 8))}px`;
  }, [ancre]);

  useEffect(() => {
    const dehors = (e) => {
      if (ref.current && ref.current.contains(e.target)) return;
      if (ancre && ancre.contains && ancre.contains(e.target)) return;
      onAnnuler();
    };
    document.addEventListener('mousedown', dehors);
    return () => document.removeEventListener('mousedown', dehors);
  }, [ancre, onAnnuler]);

  const inserer = () => {
    if (sure) onValider(sure);
    else if (champ.current) champ.current.focus();
  };

  const surTouche = (e) => {
    if (e.key === 'Enter' && e.target === champ.current) {
      e.preventDefault();
      inserer();
    } else if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      onAnnuler();
    }
  };

  return (
    <div className="fl-redac-dialogue" role="dialog" aria-labelledby={`${id}-titre`} ref={ref} onKeyDown={surTouche}>
      <p className="fl-redac-dialogue-titre" id={`${id}-titre`}>{k('lien_titre')}</p>
      <label className="fl-redac-dialogue-champ" htmlFor={`${id}-adresse`}>{k('lien_champ')}</label>
      <input
        className="fl-redac-dialogue-input"
        id={`${id}-adresse`}
        ref={champ}
        type="text"
        value={saisie}
        spellCheck={false}
        autoComplete="off"
        aria-invalid={refusee ? 'true' : 'false'}
        aria-describedby={`${id}-aide ${id}-erreur`}
        onChange={(e) => setSaisie(e.target.value)}
      />
      <p className="fl-redac-dialogue-aide" id={`${id}-aide`}>{k('lien_aide')}</p>
      <p className="fl-redac-dialogue-erreur" id={`${id}-erreur`} role="alert">{refusee ? k('lien_erreur') : ''}</p>
      <div className="fl-redac-dialogue-actions">
        {lienActif && <button type="button" className="fl-redac-action fl-redac-action-danger" onClick={onRetirer}>{k('lien_retirer')}</button>}
        <button type="button" className="fl-redac-action" onClick={onAnnuler}>{k('annuler')}</button>
        <button type="button" className="fl-redac-action fl-redac-action-primaire" onClick={inserer}>{k('lien_inserer')}</button>
      </div>
    </div>
  );
}
