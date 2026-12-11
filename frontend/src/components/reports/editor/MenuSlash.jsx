import { useLayoutEffect, useRef } from 'react';
import { useTranslation } from 'react-i18next';

export const idOption = (base, i) => `${base}-option-${i}`;

export default function MenuSlash({ id, items, index, rect, onChoisir }) {
  const { t } = useTranslation();
  const k = (cle, o) => t(`casedetail.redaction.editeur.${cle}`, o);
  const ref = useRef(null);

  useLayoutEffect(() => {
    const el = ref.current;
    if (!el || !rect) return;
    const hauteur = el.offsetHeight;
    let haut = rect.bottom + 6;
    if (haut + hauteur > window.innerHeight - 8) haut = Math.max(8, rect.top - hauteur - 6);
    el.style.top = `${haut}px`;
    el.style.left = `${Math.max(8, Math.min(rect.left, window.innerWidth - el.offsetWidth - 8))}px`;
  }, [rect, items.length]);

  useLayoutEffect(() => {
    const actif = ref.current && ref.current.querySelector('[aria-selected="true"]');
    if (actif && actif.scrollIntoView) actif.scrollIntoView({ block: 'nearest' });
  }, [index]);

  return (
    <div className="fl-redac-slash" ref={ref} onMouseDown={(e) => e.preventDefault()}>
      {items.length > 0 ? (
        <ul className="fl-redac-slash-liste" role="listbox" id={id} aria-label={k('slash_titre')}>
          {items.map((c, i) => (
            <li
              key={c.id}
              id={idOption(id, i)}
              role="option"
              aria-selected={i === index ? 'true' : 'false'}
              className="fl-redac-slash-option"
              onClick={() => onChoisir(c)}
            >
              {c.libelle}
            </li>
          ))}
        </ul>
      ) : (
        <p className="fl-redac-slash-vide">{k('slash_aucun')}</p>
      )}
      <span className="sr-only" role="status">{items.length ? k('slash_resultats', { count: items.length }) : k('slash_aucun')}</span>
    </div>
  );
}
