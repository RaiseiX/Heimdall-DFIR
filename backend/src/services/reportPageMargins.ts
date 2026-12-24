import * as Y from 'yjs';

export const MARGIN_SIDES = ['top', 'right', 'bottom', 'left'] as const;
export type MarginSide = typeof MARGIN_SIDES[number];
export type PageMargins = Partial<Record<MarginSide, number>>;

export const MARGIN_LIMITS_MM = Object.freeze({ min: 5, max: 60 });
export const MIN_WRITING_WIDTH_MM = 120;

export const pageMarginKey = (side: MarginSide): string => `page_margin_${side}`;
export const PAGE_MARGIN_KEYS: readonly string[] = MARGIN_SIDES.map(pageMarginKey);

export function isPageMargin(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= MARGIN_LIMITS_MM.min && value <= MARGIN_LIMITS_MM.max;
}

export function readPageMargins(meta: { get(key: string): unknown }): PageMargins | null {
  const margins: PageMargins = {};
  for (const side of MARGIN_SIDES) {
    const value = meta.get(pageMarginKey(side));
    if (isPageMargin(value)) margins[side] = value;
  }
  return Object.keys(margins).length > 0 ? margins : null;
}

export function pageMarginsOf(ydoc: Uint8Array): PageMargins | null {
  const doc = new Y.Doc();
  try {
    Y.applyUpdate(doc, ydoc);
    return readPageMargins(doc.getMap('meta'));
  } finally {
    doc.destroy();
  }
}

// The margins travel with the template content so that both rendering passes use the same geometry.
export function withPageMargins(content: any, margins: PageMargins | null): any {
  return margins && content && typeof content === 'object' ? { ...content, report_margins_mm: margins } : content;
}
