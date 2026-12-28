import { FRAGMENT } from '../collab/fragment.js';
import { audienceMetaKey } from '../collab/restriction.js';
import { TITLE_MAX, cleanTitle } from '../collab/label.js';

export { TITLE_MAX, cleanTitle };

const slots = (prefix) => Array.from({ length: 10 }, (_, i) => `${prefix}_${String(i + 1).padStart(2, '0')}`);

export const REPORT_KEYS = slots('custom');
export const TEMPLATE_KEYS = slots('template');
export const INTERIM_KEY = 'interim_changes';
export const INTERIM_SOURCE_KEY = 'interim_source';
export const EXTRA_KEYS = [...REPORT_KEYS, ...TEMPLATE_KEYS, INTERIM_KEY];
export const ORDER_KEY = 'section_order';
export const titleKey = (key) => `section_title:${key}`;

// An editor that is still open puts an empty paragraph back after its section is removed.
const isWritten = (node) => node.nodeName !== 'paragraph' || node.toArray().some((child) => child.nodeName || child.length > 0);
export const hasText = (doc, key) => doc.getXmlFragment(FRAGMENT(key)).toArray().some(isWritten);

function sectionsOf(doc, keys) {
  if (!doc) return [];
  const meta = doc.getMap('meta');
  return keys
    .filter((key) => typeof meta.get(titleKey(key)) === 'string' || hasText(doc, key))
    .map((key) => ({ key, title: String(meta.get(titleKey(key)) ?? '') }));
}

export const customSections = (doc) => sectionsOf(doc, REPORT_KEYS);
export const interimSections = (doc) => sectionsOf(doc, [INTERIM_KEY]);
export const storedTemplateSections = (doc) => sectionsOf(doc, TEMPLATE_KEYS);

export function readOrder(doc) {
  const value = doc ? doc.getMap('meta').get(ORDER_KEY) : null;
  return typeof value === 'string' && value ? value.split(',') : [];
}

export function orderEntries(entries, order) {
  const leading = [];
  const groups = [];
  entries.forEach((entry) => {
    if (!entry.fixed) groups.push([entry]);
    else if (groups.length) groups[groups.length - 1].push(entry);
    else leading.push(entry);
  });
  const byKey = new Map(groups.map((group) => [group[0].key, group]));
  const sorted = [...new Set(order)].filter((key) => byKey.has(key));
  groups.forEach(([{ key }], i) => {
    if (sorted.includes(key)) return;
    sorted.splice(i === 0 ? 0 : sorted.indexOf(groups[i - 1][0].key) + 1, 0, key);
  });
  return [...leading, ...sorted.flatMap((key) => byKey.get(key))];
}

export function addSection(doc, order, title) {
  const meta = doc.getMap('meta');
  const free = REPORT_KEYS.filter((key) => !meta.has(titleKey(key)) && !hasText(doc, key));
  if (!free.length) return null;
  // Deleted entries stay in the map internals. A used key can still receive text from a stale client.
  const unused = free.filter((key) => !meta._map.has(titleKey(key)) && !meta.has(audienceMetaKey(key)));
  const candidates = unused.length ? unused : free;
  // Two people adding a section at the same time should not land on the same key.
  const key = candidates[Math.floor(Math.random() * candidates.length)];
  doc.transact(() => {
    meta.set(titleKey(key), cleanTitle(title));
    meta.set(ORDER_KEY, [...order.filter((k) => k !== key), key].join(','));
  });
  return key;
}

export function renameSection(doc, key, title) {
  if (!REPORT_KEYS.includes(key)) return;
  const meta = doc.getMap('meta');
  const next = cleanTitle(title);
  if (meta.get(titleKey(key)) !== next) meta.set(titleKey(key), next);
}

export function setTemplateTitle(doc, key, title) {
  if (TEMPLATE_KEYS.includes(key)) doc.getMap('meta').set(titleKey(key), cleanTitle(title));
}

export function moveSection(doc, order, key, step) {
  const from = order.indexOf(key);
  const to = from + step;
  if (from < 0 || to < 0 || to >= order.length) return;
  const next = [...order];
  [next[from], next[to]] = [next[to], next[from]];
  doc.getMap('meta').set(ORDER_KEY, next.join(','));
}

export function removeSection(doc, key) {
  if (!REPORT_KEYS.includes(key)) return;
  const meta = doc.getMap('meta');
  const fragment = doc.getXmlFragment(FRAGMENT(key));
  // The audience restriction stays, so text re-added by a concurrent edit remains restricted.
  doc.transact(() => {
    if (fragment.length) fragment.delete(0, fragment.length);
    if (meta.has(titleKey(key))) meta.delete(titleKey(key));
    if (meta.has(ORDER_KEY)) {
      const order = readOrder(doc).filter((k) => k !== key);
      if (order.length) meta.set(ORDER_KEY, order.join(','));
      else meta.delete(ORDER_KEY);
    }
  });
}
