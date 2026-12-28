import * as Y from 'yjs';
import { FRAGMENT } from '../collab/fragment.js';
import { cleanTitle } from '../collab/label.js';
import { INTERIM_KEY, INTERIM_SOURCE_KEY, hasText, titleKey } from '../sections/customSections';

const GROUPS = ['changed', 'sections', 'iocs', 'recommendations'];

const element = (name, children = [], attrs = {}) => {
  const node = new Y.XmlElement(name);
  Object.entries(attrs).forEach(([key, value]) => node.setAttribute(key, value));
  if (children.length) node.insert(0, children);
  return node;
};
const text = (value, marks) => {
  const node = new Y.XmlText();
  node.insert(0, value, marks);
  return node;
};
const paragraph = (value, marks) => element('paragraph', [text(value, marks)]);
const heading = (value) => element('heading', [text(value)], { level: 2 });

function lineItem(group, line, words) {
  const label = line.section ? line.title || words.sectionLabel(line.section) : '';
  if (group === 'sections') return element('listItem', [paragraph(label)]);
  if (group === 'iocs') return element('listItem', [paragraph(words.ioc(line.text, line.ioc_type))]);
  if (group === 'recommendations') return element('listItem', [paragraph(line.text)]);
  if (line.change === 'removed') return element('listItem', [paragraph(words.removed(label)), paragraph(line.before, { strike: {} })]);
  return element('listItem', [
    paragraph(words.changed(label, line.text)),
    ...(line.before ? [paragraph(words.before(line.before), { strike: {} })] : []),
  ]);
}

export const omittedCount = ({ omitted }) => omitted.restricted + omitted.blocks + omitted.over_limit;
export const isEmptyProposal = (changes) => GROUPS.every((group) => !(changes[group] || []).length);

const scopeOf = ({ restriction }) => (restriction ? JSON.stringify([restriction.audiences || null, restriction.tlp || null]) : '');

export function interimNodes(changes, words) {
  const nodes = [];
  GROUPS.forEach((group) => {
    const scopes = new Map();
    (changes[group] || []).forEach((line) => scopes.set(scopeOf(line), [...(scopes.get(scopeOf(line)) || []), line]));
    const open = scopes.get('');
    if (open) nodes.push(heading(words.heading(group)), element('bulletList', open.map((line) => lineItem(group, line, words))));
    scopes.forEach((lines, scope) => {
      if (!scope) return;
      const { audiences, tlp } = lines[0].restriction;
      // A heading left outside would tell every reader that something was withheld.
      nodes.push(element('restrictedPassage', [
        ...(open ? [] : [heading(words.heading(group))]),
        element('bulletList', lines.map((line) => lineItem(group, line, words))),
      ], { ...(audiences ? { audiences } : {}), ...(tlp ? { tlp } : {}) }));
    });
  });
  if (nodes.length) return nodes;
  // "Nothing changed" would be false when changes were left out: the analyst writes the section.
  return omittedCount(changes) ? [element('paragraph')] : [paragraph(words.nothing)];
}

export function writeInterimSection(doc, changes, words) {
  const fragment = doc.getXmlFragment(FRAGMENT(INTERIM_KEY));
  const meta = doc.getMap('meta');
  doc.transact(() => {
    if (fragment.length) fragment.delete(0, fragment.length);
    fragment.insert(0, interimNodes(changes, words));
    meta.set(titleKey(INTERIM_KEY), cleanTitle(words.title));
    meta.set(INTERIM_SOURCE_KEY, changes.source.number);
  });
}

export function removeInterimSection(doc) {
  const fragment = doc.getXmlFragment(FRAGMENT(INTERIM_KEY));
  const meta = doc.getMap('meta');
  doc.transact(() => {
    if (fragment.length) fragment.delete(0, fragment.length);
    [titleKey(INTERIM_KEY), INTERIM_SOURCE_KEY].forEach((key) => { if (meta.has(key)) meta.delete(key); });
  });
}

export function interimSectionOf(doc) {
  if (!doc) return { present: false, source: null };
  const meta = doc.getMap('meta');
  return { present: meta.has(titleKey(INTERIM_KEY)) || hasText(doc, INTERIM_KEY), source: meta.get(INTERIM_SOURCE_KEY) ?? null };
}
