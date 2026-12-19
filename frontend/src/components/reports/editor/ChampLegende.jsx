import { useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { LEGENDE_MAX, legendeNettoyee } from '../collab/tableauxRapport';

const MARGE = 8;

export default function ChampLegende({ ancre, valeur = '', onAppliquer, onRetirer, onFermer, cleTitre = 'table_legende_titre', cleChamp = 'table_legende_champ' }) {
  const { t } = useTranslation();
  const k = (cle) => t(`casedetail.redaction.editeur.${cle}`);
  const id = useId();
  const [saisie, setSaisie] = useState(valeur);
  const ref = useRef(null);
  const champ = useRef(null);

  useEffect(() => {
    if (!champ.current) return;
    champ.current.focus();
    champ.current.select();
  }, []);

  useLayoutEffect(() => {
    const el = ref.current;
    if (!el || !ancre || !ancre.getBoundingClientRect) return;
    const r = ancre.getBoundingClientRect();
    const hauteur = el.offsetHeight;
    let haut = r.bottom + 8;
    if (haut + hauteur > window.innerHeight - MARGE) haut = Math.max(MARGE, r.top - hauteur - 8);
    el.style.top = `${haut}px`;
    el.style.left = `${Math.max(MARGE, Math.min(r.left, window.innerWidth - el.offsetWidth - MARGE))}px`;
  }, [ancre]);

  useEffect(() => {
    const dehors = (e) => {
      if (ref.current && ref.current.contains(e.target)) return;
      if (ancre && ancre.contains && ancre.contains(e.target)) return;
      onFermer(false);
    };
    document.addEventListener('mousedown', dehors);
    return () => document.removeEventListener('mousedown', dehors);
  }, [ancre, onFermer]);

  const appliquer = () => {
    const texte = legendeNettoyee(saisie);
    if (texte) onAppliquer(texte);
    else if (champ.current) champ.current.focus();
  };

  const surTouche = (e) => {
    if (e.key === 'Enter' && e.target === champ.current) {
      e.preventDefault();
      appliquer();
    } else if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      onFermer(true);
    }
  };

  return (
    <div className="fl-redac-dialogue" role="dialog" aria-labelledby={`${id}-titre`} ref={ref} onKeyDown={surTouche}>
      <p className="fl-redac-dialogue-titre" id={`${id}-titre`}>{k(cleTitre)}</p>
      <label className="fl-redac-dialogue-champ" htmlFor={`${id}-texte`}>{k(cleChamp)}</label>
      <input
        className="fl-redac-dialogue-input"
        id={`${id}-texte`}
        ref={champ}
        type="text"
        value={saisie}
        maxLength={LEGENDE_MAX}
        autoComplete="off"
        onChange={(e) => setSaisie(e.target.value)}
      />
      <div className="fl-redac-dialogue-actions">
        {valeur && <button type="button" className="fl-redac-action fl-redac-action-danger" onClick={onRetirer}>{k('table_legende_retirer')}</button>}
        <button type="button" className="fl-redac-action" onClick={() => onFermer(true)}>{k('annuler')}</button>
        <button type="button" className="fl-redac-action fl-redac-action-primaire" onClick={appliquer}>{k('table_legende_appliquer')}</button>
      </div>
    </div>
  );
}
