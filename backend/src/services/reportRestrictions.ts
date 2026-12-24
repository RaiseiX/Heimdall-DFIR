import * as Y from 'yjs';
import { createHash, randomUUID } from 'crypto';
import { ALL_SECTION_KEYS, EXTRA_KEYS, hasCalloutTitle, sectionTitleKey } from './reportCustomSections';
import { CLES_SECTIONS } from './reportDraftMigration';
import { FRAGMENT, INVISIBLES_RE } from './reportRichText';
import {
  AUDIENCES, PASSAGE_NODE, REMOVED_PASSAGE_NODE, TLP_LEVELS, TLP_META_KEY, arePassageAttributesValid, audienceMetaKey, isTlpLevel,
  isValidAudienceList,
} from './reportAudienceModel';

const { canonicalize } = require('./auditChain');

export interface LiftedRestrictions { sections: string[]; tlp: boolean }

interface Restriction { audiences: readonly string[]; tlp: number }
interface Unit extends Restriction { key: string; section: string }

const MAX_DEPTH = 64;
const INLINE_NODES = new Set(['footnote', 'mention']);
const ATOM_NODES = new Set(['image', 'blocSource', 'blocAnalyse', ...INLINE_NODES]);

const audiencesOf = (value: unknown): readonly string[] => {
  if (value === undefined) return AUDIENCES;
  return isValidAudienceList(value) ? value.split('+') : [];
};

const isAtLeastAsStrict = (a: Restriction, b: Restriction): boolean => a.tlp >= b.tlp && a.audiences.every((x) => b.audiences.includes(x));

const isRestricted = (r: Restriction): boolean => r.tlp >= 0 || r.audiences.length < AUDIENCES.length;

function shape(nodes: any[], depth = 0): unknown[] {
  // Fail closed: content beyond the depth limit never matches.
  if (depth > MAX_DEPTH) return [randomUUID()];
  const out: any[] = [];
  for (const node of nodes) {
    if (node instanceof Y.XmlText) {
      for (const run of node.toDelta() as { insert?: unknown; attributes?: unknown }[]) {
        if (typeof run.insert !== 'string') continue;
        const m = run.attributes ?? {};
        const last = out[out.length - 1];
        if (last && 't' in last && JSON.stringify(canonicalize(last.m)) === JSON.stringify(canonicalize(m))) last.t += run.insert;
        else out.push({ t: run.insert, m });
      }
    } else if (node instanceof Y.XmlElement) {
      const a: Record<string, unknown> = { ...node.getAttributes() };
      if (node.nodeName === 'paragraph') {
        if (a.nature === null) delete a.nature;
        if (a.confiance === null) delete a.confiance;
      }
      out.push({ n: node.nodeName, a, c: shape(node.toArray(), depth + 1) });
    }
  }
  return out;
}

const keyOf = (nodes: any[]): string => JSON.stringify(canonicalize(shape(nodes)));

function hasContent(node: any, depth = 0): boolean {
  if (depth > MAX_DEPTH) return true;
  if (node instanceof Y.XmlText) {
    return (node.toDelta() as { insert?: unknown }[]).some((op) => typeof op.insert === 'string' && op.insert.replace(INVISIBLES_RE, '').trim() !== '');
  }
  if (!(node instanceof Y.XmlElement)) return false;
  return ATOM_NODES.has(node.nodeName) || hasCalloutTitle(node) || node.toArray().some((child) => hasContent(child, depth + 1));
}

function inventory(doc: Y.Doc): { blocks: Unit[]; passages: Unit[] } {
  const meta = doc.getMap('meta');
  const blocks: Unit[] = [];
  const passages: Unit[] = [];
  for (const section of ALL_SECTION_KEYS) {
    const ofSection: Restriction = { audiences: audiencesOf(meta.get(audienceMetaKey(section))), tlp: -1 };
    const visit = (node: any, restriction: Restriction, depth: number): void => {
      if (depth > MAX_DEPTH || !(node instanceof Y.XmlElement)) return;
      if (node.nodeName === REMOVED_PASSAGE_NODE || INLINE_NODES.has(node.nodeName) || !hasContent(node)) return;
      blocks.push({ section, key: keyOf([node]), ...restriction });
      for (const child of node.toArray()) visit(child, restriction, depth + 1);
    };
    for (const node of doc.getXmlFragment(FRAGMENT(section)).toArray() as any[]) {
      if (!(node instanceof Y.XmlElement) || node.nodeName !== PASSAGE_NODE) {
        visit(node, ofSection, 1);
        continue;
      }
      if (!hasContent(node)) continue;
      const attrs = node.getAttributes() as Record<string, unknown>;
      let own: Restriction = { audiences: [], tlp: TLP_LEVELS.length };
      if (arePassageAttributesValid(attrs)) {
        own = { audiences: audiencesOf(attrs.audiences), tlp: isTlpLevel(attrs.tlp) ? TLP_LEVELS.indexOf(attrs.tlp) : -1 };
      }
      passages.push({ section, key: keyOf(node.toArray()), ...own });
      const effective = { audiences: own.audiences.filter((a) => ofSection.audiences.includes(a)), tlp: own.tlp };
      for (const child of node.toArray()) visit(child, effective, 1);
    }
  }
  return { blocks, passages };
}

function byKey(units: Unit[]): Map<string, Unit[]> {
  const out = new Map<string, Unit[]>();
  for (const unit of units) {
    const list = out.get(unit.key);
    if (list) list.push(unit);
    else out.set(unit.key, [unit]);
  }
  return out;
}

function liftedPassageSections(current: Unit[], source: Unit[]): Set<string> {
  const available = byKey(source);
  const isSame = (a: Restriction, b: Restriction) => isAtLeastAsStrict(a, b) && isAtLeastAsStrict(b, a);
  const claim = (passage: Unit, accepts: (candidate: Unit) => boolean): boolean => {
    const list = available.get(passage.key) ?? [];
    const i = list.findIndex((candidate) => candidate.section === passage.section && accepts(candidate));
    if (i < 0) return false;
    list.splice(i, 1);
    return true;
  };
  const unmatched = current.filter(isRestricted).filter((p) => !claim(p, (q) => isSame(q, p)));
  unmatched.sort((a, b) => a.audiences.length - b.audiences.length || b.tlp - a.tlp);
  return new Set(unmatched.filter((p) => !claim(p, (q) => isAtLeastAsStrict(q, p))).map((p) => p.section));
}

// Binds a confirmation to the restrictions the user was shown.
export function restrictionDigest(current: Y.Doc, lifted: LiftedRestrictions): string {
  const meta = current.getMap('meta');
  const units = inventory(current).blocks.filter(isRestricted).map((u) => [u.section, u.audiences, u.tlp, u.key]);
  const sections: unknown[] = CLES_SECTIONS.map((section) => meta.get(audienceMetaKey(section)) ?? null);
  for (const key of EXTRA_KEYS) if (meta.has(audienceMetaKey(key))) sections.push([key, meta.get(audienceMetaKey(key))]);
  return createHash('sha256').update(JSON.stringify([lifted, meta.get(TLP_META_KEY) ?? null, sections, units]), 'utf8').digest('hex');
}

export function liftedRestrictions(current: Y.Doc, source: Y.Doc): LiftedRestrictions {
  const currentMeta = current.getMap('meta');
  const sourceMeta = source.getMap('meta');
  const before = inventory(current);
  const after = inventory(source);
  const sections = liftedPassageSections(before.passages, after.passages);

  for (const section of ALL_SECTION_KEYS) {
    // A removed section keeps its restriction; there is nothing to disclose unless the source brings the section back.
    if (EXTRA_KEYS.includes(section) && !sourceMeta.has(sectionTitleKey(section)) && source.getXmlFragment(FRAGMENT(section)).length === 0) continue;
    const allowed = audiencesOf(currentMeta.get(audienceMetaKey(section)));
    if (!audiencesOf(sourceMeta.get(audienceMetaKey(section))).every((a) => allowed.includes(a))) sections.add(section);
  }

  // An intact passage is not enough: a less protected copy of its content can exist elsewhere.
  const blocksBefore = byKey(before.blocks);
  const blocksAfter = byKey(after.blocks);
  for (const block of before.blocks.filter(isRestricted)) {
    const weaker = (list: Unit[] | undefined) => (list ?? []).filter((u) => !isAtLeastAsStrict(u, block)).length;
    if (weaker(blocksAfter.get(block.key)) > weaker(blocksBefore.get(block.key))) sections.add(block.section);
  }

  const currentTlp = currentMeta.get(TLP_META_KEY);
  const sourceTlp = sourceMeta.get(TLP_META_KEY);
  const tlp = currentMeta.has(TLP_META_KEY) && sourceTlp !== currentTlp
    && !(isTlpLevel(currentTlp) && isTlpLevel(sourceTlp) && TLP_LEVELS.indexOf(sourceTlp) >= TLP_LEVELS.indexOf(currentTlp));

  return { sections: ALL_SECTION_KEYS.filter((section) => sections.has(section)), tlp };
}
