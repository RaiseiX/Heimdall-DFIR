import { useLayoutEffect, useRef } from 'react';
import { useTranslation } from 'react-i18next';

export default function PassageIa({ rect, onValider, onRetirer, onEntrer, onSortir }) {
  const { t } = useTranslation();
  const k = (cle) => t(`casedetail.redaction.editeur.${cle}`);
  const ref = useRef(null);

  useLayoutEffect(() => {
    const el = ref.current;
    if (!el || !rect) return;
    const largeur = el.offsetWidth;
    const hauteur = el.offsetHeight;
    let haut = rect.top - hauteur - 8;
    if (haut < 4) haut = rect.bottom + 8;
    const gauche = rect.left + rect.width / 2 - largeur / 2;
    el.style.top = `${haut}px`;
    el.style.left = `${Math.max(8, Math.min(gauche, window.innerWidth - largeur - 8))}px`;
  }, [rect]);

  const surTouche = (e) => {
    if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
    const boutons = [...ref.current.querySelectorAll('button')];
    const i = boutons.indexOf(document.activeElement);
    if (i < 0) return;
    e.preventDefault();
    const n = (i + (e.key === 'ArrowRight' ? 1 : -1) + boutons.length) % boutons.length;
    boutons.forEach((b, j) => { b.tabIndex = j === n ? 0 : -1; });
    boutons[n].focus();
  };

  return (
    <div
      className="fl-redac-bulle"
      role="toolbar"
      aria-label={k('ia_groupe')}
      ref={ref}
      onMouseEnter={onEntrer}
      onMouseLeave={onSortir}
      onMouseDown={(e) => { if (e.target.closest && e.target.closest('button')) e.preventDefault(); }}
      onKeyDown={surTouche}
    >
      <button type="button" className="fl-redac-outil fl-redac-outil-mot" tabIndex={0} onClick={onValider}>{k('ia_valider')}</button>
      <button type="button" className="fl-redac-outil fl-redac-outil-mot" tabIndex={-1} onClick={onRetirer}>{k('ia_retirer')}</button>
    </div>
  );
}
