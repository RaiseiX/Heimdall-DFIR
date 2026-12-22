import { useEffect, useLayoutEffect, useRef } from 'react';
import { createPortal } from 'react-dom';
import { Check } from 'lucide-react';
import './blocs.css';

const MARGE = 8;

export default function Menu({ nom, items, ancre, onFermer }) {
  const ref = useRef(null);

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
  }, [ancre, items]);

  useEffect(() => {
    const premier = ref.current && (ref.current.querySelector('[aria-checked="true"]:not(:disabled)') || ref.current.querySelector('button:not(:disabled)'));
    if (premier) premier.focus();
  }, []);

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
    const actifs = [...ref.current.querySelectorAll('button:not(:disabled)')];
    const i = actifs.indexOf(document.activeElement);
    let cible = null;
    if (e.key === 'ArrowDown') cible = actifs[(i + 1) % actifs.length];
    else if (e.key === 'ArrowUp') cible = actifs[(i - 1 + actifs.length) % actifs.length];
    else if (e.key === 'Home') cible = actifs[0];
    else if (e.key === 'End') cible = actifs[actifs.length - 1];
    if (cible) {
      cible.focus();
      e.preventDefault();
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
    <div className="fl-redac-menu" ref={ref} onKeyDown={surTouche}>
      <div className="fl-redac-menu-liste" role="menu" aria-label={nom}>
        {items.map((item, i) => {
          if (item.sep) return <div key={`sep-${i}`} className="fl-redac-menu-sep" role="separator" />;
          if (item.groupe) return <div key={`groupe-${i}`} className="fl-redac-menu-groupe" role="presentation">{item.groupe}</div>;
          const role = item.radio ? 'menuitemradio' : item.check ? 'menuitemcheckbox' : 'menuitem';
          const coche = item.radio || item.check ? { 'aria-checked': item.coche ? 'true' : 'false' } : {};
          return (
            <button
              key={item.id}
              type="button"
              className="fl-redac-menu-item"
              role={role}
              tabIndex={-1}
              disabled={item.desactive}
              onMouseDown={(e) => e.preventDefault()}
              onClick={item.onSelect}
              {...coche}
            >
              <span className="fl-redac-menu-ico" aria-hidden="true">{item.coche ? <Check size={16} /> : null}</span>
              <span>{item.libelle}</span>
              <span className={item.note === undefined ? 'fl-redac-kbd' : 'fl-redac-menu-note'}>{item.note === undefined ? (item.kbd || '') : item.note}</span>
            </button>
          );
        })}
      </div>
    </div>,
    document.body,
  );
}
