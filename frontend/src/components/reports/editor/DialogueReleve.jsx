import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { releverAnalyse } from './contenuAnalyse';
import ErreurAnalyse from './ErreurAnalyse';
import './blocs.css';

const FOCALISABLES = 'button:not(:disabled)';

export default function DialogueReleve({ caseId, type, onInserer, onFermer }) {
  const { t } = useTranslation();
  const k = (cle, o) => t(`casedetail.redaction.analyses.${cle}`, o);
  const id = useId();
  const ref = useRef(null);
  const precedent = useRef(null);
  const annulation = useRef(null);
  const demarre = useRef(false);
  const actif = useRef(true);
  const [occupe, setOccupe] = useState(true);
  const [erreur, setErreur] = useState(null);
  const titreId = `${id}-titre`;

  const lancer = useCallback(async () => {
    if (annulation.current) annulation.current.abort();
    const controle = new AbortController();
    annulation.current = controle;
    setOccupe(true);
    setErreur(null);
    try {
      const attrs = await releverAnalyse(caseId, type, undefined, controle.signal);
      if (!controle.signal.aborted && actif.current) onInserer(attrs);
    } catch (e) {
      if (controle.signal.aborted || !actif.current) return;
      setErreur(e);
      setOccupe(false);
    }
  }, [caseId, type, onInserer]);

  useEffect(() => {
    actif.current = true;
    if (!demarre.current) {
      demarre.current = true;
      lancer();
    }
    return () => { actif.current = false; };
  }, [lancer]);

  const fermer = useCallback(() => {
    if (annulation.current) annulation.current.abort();
    onFermer();
  }, [onFermer]);

  useLayoutEffect(() => {
    precedent.current = document.activeElement;
    const premier = ref.current && ref.current.querySelector(FOCALISABLES);
    if (premier) premier.focus({ preventScroll: true });
    return () => {
      const el = precedent.current;
      if (el && el.isConnected && typeof el.focus === 'function') el.focus({ preventScroll: true });
    };
  }, []);

  useEffect(() => {
    const surTouche = (e) => {
      if (e.key !== 'Escape') return;
      e.preventDefault();
      e.stopPropagation();
      fermer();
    };
    document.addEventListener('keydown', surTouche, true);
    return () => document.removeEventListener('keydown', surTouche, true);
  }, [fermer]);

  const surTouche = (e) => {
    if (e.key !== 'Tab') return;
    const liste = [...ref.current.querySelectorAll(FOCALISABLES)];
    if (liste.length === 0) {
      e.preventDefault();
      return;
    }
    const premier = liste[0];
    const dernier = liste[liste.length - 1];
    if (e.shiftKey && document.activeElement === premier) {
      e.preventDefault();
      dernier.focus();
    } else if (!e.shiftKey && document.activeElement === dernier) {
      e.preventDefault();
      premier.focus();
    }
  };

  return (
    <div className="fl-bloc-dialogue" role="dialog" aria-modal="true" aria-labelledby={titreId} aria-busy={occupe ? 'true' : 'false'} ref={ref} onKeyDown={surTouche}>
      <div className="fl-bloc-dialogue-entete">
        <h2 className="fl-bloc-dialogue-titre" id={titreId}>{k(`releve_titre_${type}`)}</h2>
      </div>
      <p className="fl-bloc-dialogue-pied">{k('releve_aide')}</p>
      <p className="fl-bloc-dialogue-message" role="status">{occupe ? k('releve_chargement') : ''}</p>
      <ErreurAnalyse erreur={erreur} k={k} onReessayer={lancer} occupe={occupe} classe="fl-bloc-dialogue-message fl-bloc-erreur" />
      <div className="fl-bloc-dialogue-actions">
        <button type="button" className="fl-redac-action" onClick={fermer}>{k('annuler')}</button>
      </div>
    </div>
  );
}
