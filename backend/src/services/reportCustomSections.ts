import * as Y from 'yjs';
import { CALLOUT_NODE, cleanLabel } from './reportCallouts';
import { CLES_SECTIONS } from './reportDraftMigration';

export * from './reportCallouts';

const numbered = (prefix: string): string[] => Array.from({ length: 10 }, (_, i) => `${prefix}_${String(i + 1).padStart(2, '0')}`);

export const CUSTOM_KEYS: readonly string[] = numbered('custom');
export const TEMPLATE_KEYS: readonly string[] = numbered('template');
// Opens the report in every template, whatever the stored section order.
export const INTERIM_KEY = 'interim_changes';
export const INTERIM_SOURCE_META = 'interim_source';
export const isInterimSource = (v: unknown): v is number => Number.isInteger(v) && (v as number) >= 1 && (v as number) <= 9999;
// This order is part of the canonical content and must not change.
export const EXTRA_KEYS: readonly string[] = [...TEMPLATE_KEYS, ...CUSTOM_KEYS, INTERIM_KEY];
export const ALL_SECTION_KEYS: readonly string[] = [...CLES_SECTIONS, ...EXTRA_KEYS];

export const SECTION_ORDER_META = 'section_order';
export const SECTION_TITLE_PREFIX = 'section_title:';
export const sectionTitleKey = (key: string): string => SECTION_TITLE_PREFIX + key;
export const UNTITLED_SECTION = 'Section sans titre';

export function isValidSectionOrder(value: unknown): value is string {
  if (typeof value !== 'string' || value.length > 1000) return false;
  const keys = value.split(',');
  return new Set(keys).size === keys.length && keys.every((k) => ALL_SECTION_KEYS.includes(k));
}

export function readSectionOrder(value: unknown): string[] | null {
  if (typeof value !== 'string') return null;
  return [...new Set(value.split(','))].filter((k) => ALL_SECTION_KEYS.includes(k));
}

export function readSectionTitles(meta: Y.Map<unknown>): Record<string, string> {
  const titles: Record<string, string> = {};
  for (const key of EXTRA_KEYS) if (meta.has(sectionTitleKey(key))) titles[key] = cleanLabel(meta.get(sectionTitleKey(key)));
  return titles;
}

export const hasCalloutTitle = (node: Y.XmlElement): boolean =>
  node.nodeName === CALLOUT_NODE && cleanLabel(node.getAttribute('title')).trim() !== '';

// Keys outside the longest common subsequence are the moved ones; ties keep built-in sections in place.
export function movedSections(before: readonly string[], after: readonly string[]): string[] {
  const weight = (key: string): number => (EXTRA_KEYS.includes(key) ? 1 : 2);
  const table = Array.from({ length: before.length + 1 }, () => new Array<number>(after.length + 1).fill(0));
  for (let i = before.length - 1; i >= 0; i -= 1) {
    for (let j = after.length - 1; j >= 0; j -= 1) {
      table[i][j] = before[i] === after[j] ? table[i + 1][j + 1] + weight(before[i]) : Math.max(table[i + 1][j], table[i][j + 1]);
    }
  }
  const kept = new Set<string>();
  for (let i = 0, j = 0; i < before.length && j < after.length;) {
    if (before[i] === after[j]) { kept.add(before[i]); i += 1; j += 1; }
    else if (table[i + 1][j] >= table[i][j + 1]) i += 1;
    else j += 1;
  }
  return after.filter((key) => !kept.has(key));
}

export const keysWithContent = (doc: Y.Doc, builtins: readonly string[], fragmentName: (key: string) => string): string[] =>
  [...builtins, ...EXTRA_KEYS.filter((key) => doc.getMap('meta').has(sectionTitleKey(key)) || doc.getXmlFragment(fragmentName(key)).length > 0)];

export function draftLayout(meta: Y.Map<unknown>): { titres?: Record<string, string>; ordre?: string[] } {
  const titres = readSectionTitles(meta);
  const ordre = readSectionOrder(meta.get(SECTION_ORDER_META));
  return { ...(Object.keys(titres).length > 0 ? { titres } : {}), ...(ordre ? { ordre } : {}) };
}

// Shared with the editor: a fixed text stays attached to the editable section before it.
export function orderSections(order: readonly string[] | null, entries: readonly string[], fixed: ReadonlySet<string> = new Set()): string[] {
  if (!order) return [...entries];
  const editable = entries.filter((k) => !fixed.has(k));
  const result = [...new Set(order)].filter((k) => editable.includes(k));
  editable.forEach((key, i) => {
    if (!result.includes(key)) result.splice(i === 0 ? 0 : result.indexOf(editable[i - 1]) + 1, 0, key);
  });
  const leading: string[] = [];
  const attached = new Map<string, string[]>();
  let previous: string | null = null;
  for (const key of entries) {
    if (!fixed.has(key)) previous = key;
    else if (previous === null) leading.push(key);
    else attached.set(previous, [...(attached.get(previous) ?? []), key]);
  }
  return [...leading, ...result.flatMap((key) => [key, ...(attached.get(key) ?? [])])];
}
