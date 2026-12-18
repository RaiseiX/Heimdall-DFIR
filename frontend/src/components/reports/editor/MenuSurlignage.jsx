import { useEffect, useLayoutEffect, useRef } from 'react';
import { createPortal } from 'react-dom';
import { COULEURS_PALETTE } from '../collab/marquesTexte';

const MARGE = 8;
const COLONNES = 6;
const RETRAIT = COULEURS_PALETTE;

export default function MenuSurlignage({ nom, ancre, actuel, libelleCouleur, libelleRetirer, onChoisir, onRetirer, onFermer }) {
  const ref = useRef(null);
  const hote = (ancre && ancre.closest && ancre.closest('.fl-redac-editeur')) || document.body;

  useLayoutEffect(() => {
    const menu = ref.current;
    if (!menu || !ancre) return;
    const r = ancre.getBoundingClientRect();
    const largeur = menu.offsetWidth;
    const hauteur = menu.offsetHeight;
    let haut = r.bottom + 4;
    if (haut + hauteur > window.innerHeight - MARGE) haut = Math.max(MARGE, r.top - hauteur - 4);
    menu.style.top = `${haut}px`;
    menu.style.left = `${Math.max(MARGE, Math.min(r.left, window.innerWidth - largeur - MARGE))}px`;
  }, [ancre]);

  useEffect(() => {
    const boutons = ref.current ? [...ref.current.querySelectorAll('button')] : [];
    const cible = boutons[Number.isInteger(actuel) ? actuel : 0] || boutons[0];
    if (cible) cible.focus();
  }, [actuel]);

  useEffect(() => {
    const dehors = (e) => {
      if (ref.current && ref.current.contains(e.target)) return;
      if (ancre && ancre.contains(e.target)) return;
      onFermer(false);
    };
    document.addEventListener('mousedown', dehors);
    return () => document.removeEventListener('mousedown', dehors);
  }, [ancre, onFermer]);

  const surTouche = (e) => {
    const boutons = [...ref.current.querySelectorAll('button')];
    const i = boutons.indexOf(document.activeElement);
    let n = -1;
    if (e.key === 'ArrowRight') n = (i + 1) % boutons.length;
    else if (e.key === 'ArrowLeft') n = (i - 1 + boutons.length) % boutons.length;
    else if (e.key === 'ArrowDown') n = i === RETRAIT ? 0 : i + COLONNES >= RETRAIT ? RETRAIT : i + COLONNES;
    else if (e.key === 'ArrowUp') n = i === RETRAIT ? RETRAIT - COLONNES : i - COLONNES < 0 ? RETRAIT : i - COLONNES;
    else if (e.key === 'Home') n = 0;
    else if (e.key === 'End') n = boutons.length - 1;
    if (n >= 0 && boutons[n]) {
      e.preventDefault();
      boutons[n].focus();
      return;
    }
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      onFermer(true);
    } else if (e.key === 'Tab') {
      onFermer(false);
    }
  };

  return createPortal(
    <div className="fl-redac-surlignage" ref={ref} onKeyDown={surTouche}>
      <div className="fl-redac-surlignage-grille" role="menu" aria-label={nom}>
        {Array.from({ length: COULEURS_PALETTE }, (_, i) => (
          <button
            key={i}
            type="button"
            className="fl-pastille"
            role="menuitemradio"
            aria-checked={actuel === i ? 'true' : 'false'}
            aria-label={libelleCouleur(i)}
            title={libelleCouleur(i)}
            data-couleur={i}
            tabIndex={-1}
            onMouseDown={(e) => e.preventDefault()}
            onClick={() => onChoisir(i)}
          />
        ))}
        <button
          type="button"
          className="fl-redac-surlignage-retirer"
          role="menuitem"
          tabIndex={-1}
          onMouseDown={(e) => e.preventDefault()}
          onClick={onRetirer}
        >
          {libelleRetirer}
        </button>
      </div>
    </div>,
    hote,
  );
}
