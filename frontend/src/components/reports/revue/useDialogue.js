import { useEffect, useRef } from 'react';

const FOCALISABLES = 'button:not(:disabled), input:not(:disabled), textarea:not(:disabled)';

export default function useDialogue(onAnnuler, cibleInitiale = null) {
  const racine = useRef(null);
  const annuler = useRef(onAnnuler);
  annuler.current = onAnnuler;

  useEffect(() => {
    const origine = document.activeElement;
    const cible = racine.current && (cibleInitiale ? racine.current.querySelector(cibleInitiale) : null);
    const premier = cible || (racine.current && racine.current.querySelector(FOCALISABLES));
    if (premier) premier.focus();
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

  return { racine, circuler };
}
