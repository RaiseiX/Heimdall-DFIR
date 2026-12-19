import { useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { NOTE_MAX, noteNettoyee } from '../collab/noteBasPage';

const MARGE = 8;

export default function FenetreNote({ ancre, valeur = '', onAppliquer, onRetirer, onFermer }) {
  const { t } = useTranslation();
  const k = (cle, o) => t(`casedetail.redaction.editeur.${cle}`, o);
  const id = useId();
  const [saisie, setSaisie] = useState(valeur);
  const [invalide, setInvalide] = useState(false);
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
    const texte = noteNettoyee(saisie);
    if (texte) {
      onAppliquer(texte);
      return;
    }
    setInvalide(true);
    if (champ.current) champ.current.focus();
  };

  const surTouche = (e) => {
    if (e.key === 'Enter' && !e.shiftKey && e.target === champ.current) {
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
      <p className="fl-redac-dialogue-titre" id={`${id}-titre`}>{k('note_titre')}</p>
      <label className="fl-redac-dialogue-champ" htmlFor={`${id}-texte`}>{k('note_champ')}</label>
      <textarea
        className="fl-redac-dialogue-input fl-redac-note-champ"
        id={`${id}-texte`}
        ref={champ}
        value={saisie}
        maxLength={NOTE_MAX}
        rows={4}
        autoComplete="off"
        aria-invalid={invalide ? 'true' : 'false'}
        aria-describedby={`${id}-compteur ${id}-erreur`}
        onChange={(e) => { setSaisie(e.target.value); setInvalide(false); }}
      />
      <p className="fl-redac-dialogue-aide" id={`${id}-compteur`}>{k('note_compteur', { n: saisie.length, max: NOTE_MAX })}</p>
      <p className="fl-redac-dialogue-erreur" id={`${id}-erreur`} role="alert">{invalide ? k('note_vide') : ''}</p>
      <div className="fl-redac-dialogue-actions">
        {valeur && <button type="button" className="fl-redac-action fl-redac-action-danger" data-note-retirer onClick={onRetirer}>{k('note_retirer')}</button>}
        <button type="button" className="fl-redac-action" onClick={() => onFermer(true)}>{k('annuler')}</button>
        <button type="button" className="fl-redac-action fl-redac-action-primaire" onClick={appliquer}>{k('note_appliquer')}</button>
      </div>
    </div>
  );
}
