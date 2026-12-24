import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { finsDePage } from './styleModele';

const memes = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

function pagePadding(el) {
  const style = getComputedStyle(el);
  return { top: parseFloat(style.paddingTop) || 0, bottom: parseFloat(style.paddingBottom) || 0 };
}

function Repere({ y, n }) {
  const { t } = useTranslation();
  const ref = useRef(null);
  useLayoutEffect(() => {
    if (ref.current) ref.current.style.top = `${y}px`;
  }, [y]);
  return (
    <div ref={ref} className="fl-redac-fin-page" data-fin-page={n} aria-hidden="true">
      <span>{t('casedetail.redaction.editeur.fin_page', { n })}</span>
    </div>
  );
}

export default function ReperesPage({ cible, hauteurUtile }) {
  const [positions, setPositions] = useState([]);

  useEffect(() => {
    const el = cible.current;
    if (!el || !hauteurUtile) {
      setPositions((p) => (p.length ? [] : p));
      return undefined;
    }
    const mesurer = () => {
      const { top, bottom } = pagePadding(el);
      const suivant = finsDePage(el.scrollHeight - top - bottom, hauteurUtile).map((y) => Math.round(y + top));
      setPositions((p) => (memes(p, suivant) ? p : suivant));
    };
    mesurer();
    if (typeof ResizeObserver === 'undefined') return undefined;
    const observateur = new ResizeObserver(mesurer);
    observateur.observe(el);
    return () => observateur.disconnect();
  }, [cible, hauteurUtile]);

  return positions.map((y, i) => <Repere key={y} y={y} n={i + 1} />);
}
