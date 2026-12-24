export const MARGIN_SIDES = ['top', 'right', 'bottom', 'left'];
export const pageMarginKey = (side) => `page_margin_${side}`;

const MM_TO_PT = 72 / 25.4;
const isMm = (value) => typeof value === 'number' && Number.isFinite(value) && value >= 0 && value <= 2000;
const isSides = (value) => Boolean(value) && MARGIN_SIDES.every((side) => isMm(value[side]));

export function safeLayout(page) {
  if (!page || !isMm(page.width_mm) || !isMm(page.height_mm) || !isMm(page.max_mm) || !isMm(page.min_writing_width_mm)) return null;
  return isSides(page.margins_mm) && isSides(page.min_mm) ? page : null;
}

export function readMargins(doc) {
  const margins = {};
  if (!doc) return margins;
  const meta = doc.getMap('meta');
  MARGIN_SIDES.forEach((side) => {
    const value = meta.get(pageMarginKey(side));
    if (Number.isInteger(value)) margins[side] = value;
  });
  return margins;
}

// Mirrors effectiveMargins on the server: both must give the same page.
export function effectiveMargins(layout, margins) {
  const result = { ...layout.margins_mm };
  if (!margins) return result;
  MARGIN_SIDES.forEach((side) => {
    if (margins[side] !== undefined) result[side] = Math.max(layout.min_mm[side], margins[side]);
  });
  if (MARGIN_SIDES.every((side) => margins[side] === undefined)) return result;
  ['right', 'left'].forEach((side) => {
    const missing = layout.min_writing_width_mm - (layout.width_mm - result.left - result.right);
    if (missing > 0) result[side] = Math.max(layout.min_mm[side], result[side] - missing);
  });
  return result;
}

export function marginRange(layout, margins, side) {
  const opposite = { left: 'right', right: 'left' }[side];
  const room = opposite ? layout.width_mm - layout.min_writing_width_mm - margins[opposite] : layout.max_mm;
  const min = Math.ceil(layout.min_mm[side]);
  if (min > layout.max_mm) return { min: margins[side], max: margins[side] };
  return { min, max: Math.max(min, Math.floor(Math.min(layout.max_mm, room))) };
}

export function clampMargin(layout, margins, side, value) {
  const { min, max } = marginRange(layout, margins, side);
  if (min === max) return min;
  if (value === layout.margins_mm[side] && value <= max) return value;
  return Math.max(min, Math.min(max, Math.round(value)));
}

export function writingAreaVariables(layout, margins) {
  const points = (mm) => `${Math.round(mm * MM_TO_PT * 100) / 100}pt`;
  return {
    '--rpt-largeur-utile': points(layout.width_mm - margins.left - margins.right),
    '--rpt-hauteur-utile': points(layout.height_mm - margins.top - margins.bottom),
  };
}
