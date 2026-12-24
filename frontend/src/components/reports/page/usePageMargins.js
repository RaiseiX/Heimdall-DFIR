import { useCallback, useEffect, useMemo, useState } from 'react';
import { MARGIN_SIDES, clampMargin, effectiveMargins, pageMarginKey, readMargins } from './pageMargins';

const same = (a, b) => MARGIN_SIDES.every((side) => a[side] === b[side]);

export default function usePageMargins(doc, layout) {
  const [stored, setStored] = useState(() => readMargins(doc));

  useEffect(() => {
    setStored(readMargins(doc));
    if (!doc) return undefined;
    const meta = doc.getMap('meta');
    const refresh = () => setStored((previous) => {
      const next = readMargins(doc);
      return same(previous, next) ? previous : next;
    });
    meta.observe(refresh);
    return () => meta.unobserve(refresh);
  }, [doc]);

  const margins = useMemo(() => (layout ? effectiveMargins(layout, stored) : null), [layout, stored]);

  const setMargin = useCallback((side, value) => {
    if (!doc || !layout || !MARGIN_SIDES.includes(side) || !Number.isFinite(value)) return;
    const next = clampMargin(layout, effectiveMargins(layout, readMargins(doc)), side, value);
    const meta = doc.getMap('meta');
    const key = pageMarginKey(side);
    if (next === layout.margins_mm[side] || next > layout.max_mm) {
      if (meta.has(key)) meta.delete(key);
    } else if (meta.get(key) !== next) {
      meta.set(key, next);
    }
  }, [doc, layout]);

  const reset = useCallback(() => {
    if (!doc) return;
    const meta = doc.getMap('meta');
    doc.transact(() => MARGIN_SIDES.forEach((side) => {
      if (meta.has(pageMarginKey(side))) meta.delete(pageMarginKey(side));
    }));
  }, [doc]);

  return { margins, customized: MARGIN_SIDES.some((side) => stored[side] !== undefined), setMargin, reset };
}
