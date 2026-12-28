import * as Y from 'yjs';
import { migrerBrouillon } from './reportDraftMigration';
import { CLES_MISE_EN_PAGE, contenuCanonique, hashContenu } from './reportCanonique';
import { FRAGMENT, INVISIBLES_RE } from './reportRichText';
import {
  PASSAGE_NODE, REMOVED_PASSAGE_NODE, arePassageAttributesValid, audienceMetaKey, isAudienceAllowed, isTlpAllowed, isValidExportTarget,
} from './reportAudienceModel';
import type { ExportTarget } from './reportAudienceModel';
import { PAGE_MARGIN_KEYS } from './reportPageMargins';
import {
  ALL_SECTION_KEYS, EXTRA_KEYS, INTERIM_KEY, INTERIM_SOURCE_META, SECTION_ORDER_META, cleanLabel, hasCalloutTitle, readSectionOrder, sectionTitleKey,
} from './reportCustomSections';

export interface RemovedPassage { section: string; position: number }

export interface FilterResult {
  ydoc: Uint8Array;
  filteredSha256: string;
  excludedSections: string[];
  removedSections: string[];
  emptiedSections: string[];
  removedPassages: RemovedPassage[];
}

type YNode = Y.XmlElement | Y.XmlText;

const MAX_DEPTH = 64;
const KEPT_META_KEYS = ['format', 'ia_utilisee', 'ia_modele', 'relecture_langue', ...CLES_MISE_EN_PAGE, ...PAGE_MARGIN_KEYS];
const ATOMS = new Set(['image', 'footnote', 'mention', 'blocSource', 'blocAnalyse']);

function hasContent(node: any, depth = 0): boolean {
  if (depth > MAX_DEPTH) return true;
  if (node instanceof Y.XmlText) {
    return (node.toDelta() as { insert?: unknown }[]).some((op) => typeof op.insert === 'string' && op.insert.replace(INVISIBLES_RE, '').trim() !== '');
  }
  if (!(node instanceof Y.XmlElement)) return false;
  return ATOMS.has(node.nodeName) || hasCalloutTitle(node) || node.toArray().some((child) => hasContent(child, depth + 1));
}

function copyText(source: Y.XmlText): Y.XmlText {
  const copy = new Y.XmlText();
  const ops = (source.toDelta() as { insert?: unknown; attributes?: Record<string, unknown> }[])
    .filter((op) => typeof op.insert === 'string')
    .map((op) => (op.attributes ? { insert: op.insert, attributes: structuredClone(op.attributes) } : { insert: op.insert }));
  copy.applyDelta(ops, { sanitize: false });
  return copy;
}

// Rebuild rather than delete: an encoded Yjs state can still carry deleted content.
function copyNodes(nodes: any[], depth: number): YNode[] {
  const output: YNode[] = [];
  if (depth > MAX_DEPTH) return output;
  for (const node of nodes) {
    if (node instanceof Y.XmlText) {
      output.push(copyText(node));
    } else if (node instanceof Y.XmlElement && node.nodeName !== PASSAGE_NODE && node.nodeName !== REMOVED_PASSAGE_NODE) {
      const copy = new Y.XmlElement(node.nodeName);
      for (const [key, value] of Object.entries(node.getAttributes())) {
        (copy as Y.XmlElement<any>).setAttribute(key, value as any);
      }
      const children = copyNodes(node.toArray(), depth + 1);
      if (children.length > 0) copy.insert(0, children);
      output.push(copy);
    }
  }
  return output;
}

export function filterReportDoc(ydoc: Uint8Array, target: ExportTarget): FilterResult {
  if (!isValidExportTarget(target)) throw new Error('invalid_target');
  const source = new Y.Doc();
  const filtered = new Y.Doc();
  try {
    Y.applyUpdate(source, ydoc);
    migrerBrouillon(source);
    const meta = source.getMap('meta');
    const excludedSections: string[] = [];
    const removedSections: string[] = [];
    const emptiedSections: string[] = [];
    const removedPassages: RemovedPassage[] = [];

    const withheld = new Set<string>();
    const titleOf = (section: string): unknown => (EXTRA_KEYS.includes(section) ? meta.get(sectionTitleKey(section)) : undefined);

    filtered.transact(() => {
      for (const section of ALL_SECTION_KEYS) {
        const nodes = source.getXmlFragment(FRAGMENT(section)).toArray() as any[];
        if (!isAudienceAllowed(meta.get(audienceMetaKey(section)), target.audience)) {
          excludedSections.push(section);
          withheld.add(section);
          if (cleanLabel(titleOf(section)).trim() !== '' || nodes.some((n) => hasContent(n))) removedSections.push(section);
          continue;
        }
        const output: YNode[] = [];
        let removedCount = 0;
        let contentLeft = false;
        const keep = (kept: any[]): void => {
          if (kept.some((n) => hasContent(n))) contentLeft = true;
          output.push(...copyNodes(kept, 1));
        };
        nodes.forEach((node, position) => {
          if (!(node instanceof Y.XmlElement)) return;
          if (node.nodeName !== PASSAGE_NODE) {
            keep([node]);
            return;
          }
          const attrs = node.getAttributes() as Record<string, unknown>;
          // Fail closed: concurrent edits can strip every attribute from a passage.
          if (arePassageAttributesValid(attrs) && isAudienceAllowed(attrs.audiences, target.audience) && isTlpAllowed(attrs.tlp, target.tlp)) {
            keep(node.toArray());
          } else if (hasContent(node)) {
            removedCount += 1;
            removedPassages.push({ section, position });
            if (target.audience === 'legal') output.push(new Y.XmlElement(REMOVED_PASSAGE_NODE));
          }
        });
        if (removedCount > 0 && !contentLeft) {
          emptiedSections.push(section);
          // Only a legal reader is told that something was withheld from an emptied section.
          if (target.audience !== 'legal' && EXTRA_KEYS.includes(section)) {
            withheld.add(section);
            continue;
          }
        }
        if (output.length > 0) filtered.getXmlFragment(FRAGMENT(section)).insert(0, output);
      }
      const settings = filtered.getMap('meta');
      for (const key of KEPT_META_KEYS) {
        const value = meta.get(key);
        if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') settings.set(key, value);
      }
      for (const section of EXTRA_KEYS) {
        const title = titleOf(section);
        if (typeof title === 'string' && !withheld.has(section)) settings.set(sectionTitleKey(section), title);
      }
      if (meta.has(INTERIM_SOURCE_META) && !withheld.has(INTERIM_KEY)) settings.set(INTERIM_SOURCE_META, meta.get(INTERIM_SOURCE_META));
      const order = readSectionOrder(meta.get(SECTION_ORDER_META))?.filter((key) => !withheld.has(key));
      if (order && order.length > 0) settings.set(SECTION_ORDER_META, order.join(','));
    });

    return {
      ydoc: Y.encodeStateAsUpdate(filtered),
      filteredSha256: hashContenu(contenuCanonique(filtered)),
      excludedSections,
      removedSections,
      emptiedSections,
      removedPassages,
    };
  } finally {
    source.destroy();
    filtered.destroy();
  }
}
