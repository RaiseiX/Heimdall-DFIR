import { createHash } from 'crypto';
import * as Y from 'yjs';
import { migrerBrouillon } from './reportDraftMigration';
import { ALL_SECTION_KEYS, EXTRA_KEYS, sectionTitleKey } from './reportCustomSections';
import { FRAGMENT, INVISIBLES_RE } from './reportRichText';
import { filterReportDoc } from './reportAudienceFilter';
import type { FilterResult } from './reportAudienceFilter';
import { TLP_LEVELS, TLP_META_KEY, isAudience, isTlpLevel } from './reportAudienceModel';
import type { Audience, ExportTarget, TlpLevel } from './reportAudienceModel';

export const ALL_DATA_SECTIONS = ['summary', 'evidence', 'timeline', 'iocs', 'mitre', 'killchain', 'workflow', 'triage', 'yara', 'threat_intel', 'bookmarks', 'hayabusa', 'sigma', 'custody', 'dfiq'];
export const ANNEX_ITEMS_LISTED_MAX = 50;
export const AUDIENCE_LABELS: Record<Audience, string> = { executive: 'Direction', technical: 'Technique', legal: 'Judiciaire' };
export const tlpLabel = (tlp: TlpLevel): string => (tlp === 'amber_strict' ? 'AMBER+STRICT' : tlp.toUpperCase());

export interface RequestedTarget extends ExportTarget { targeted: boolean }

export interface ExportView extends FilterResult {
  target: ExportTarget;
  targeted: boolean;
  restricted: boolean;
  reportTlp: TlpLevel | null;
  hiddenSections: string[];
  sourceYdoc: Uint8Array;
}

export class TlpBelowReportError extends Error {
  readonly status = 400;
  readonly code = 'tlp_below_report';
  constructor() { super('Le TLP demandé est inférieur à celui du rapport'); }
}

export const needsRemovalConfirmation = (r: { annex_items: { total: number; incomplete?: boolean }; repeated_text: { total: number } }): boolean =>
  r.annex_items.total > 0 || r.annex_items.incomplete === true || r.repeated_text.total > 0;

export function parseExportTarget(audience: unknown, tlp: unknown): RequestedTarget | null {
  const a = audience ?? null;
  const t = tlp ?? null;
  if ((a !== null && !isAudience(a)) || (t !== null && !isTlpLevel(t))) return null;
  return { audience: a as Audience | null, tlp: t as TlpLevel | null, targeted: a !== null || t !== null };
}

function readReportTlp(ydoc: Uint8Array): TlpLevel | null {
  const doc = new Y.Doc();
  try {
    Y.applyUpdate(doc, ydoc);
    const value = doc.getMap('meta').get(TLP_META_KEY);
    return isTlpLevel(value) ? value : null;
  } finally {
    doc.destroy();
  }
}

export function filterForExport(ydoc: Uint8Array, requested: RequestedTarget): ExportView {
  const reportTlp = readReportTlp(ydoc);
  // Unmarked text carries the level of the report, so a lower label would be false.
  if (reportTlp && requested.tlp && TLP_LEVELS.indexOf(requested.tlp) < TLP_LEVELS.indexOf(reportTlp)) throw new TlpBelowReportError();
  const target: ExportTarget = { audience: requested.audience, tlp: requested.tlp ?? reportTlp };
  const filtered = filterReportDoc(ydoc, target);
  return {
    ...filtered,
    target,
    targeted: requested.targeted,
    reportTlp,
    restricted: requested.targeted || filtered.removedPassages.length > 0 || filtered.removedSections.length > 0,
    // Legal readers get a marker where content was withheld; other audiences get no trace of an emptied section.
    hiddenSections: target.audience === 'legal' ? filtered.excludedSections : [...filtered.excludedSections, ...filtered.emptiedSections],
    sourceYdoc: ydoc,
  };
}

export function distributionFor(view: ExportView) {
  const { audience, tlp } = view.target;
  if (!view.restricted && tlp === null) return null;
  const legal = audience === 'legal';
  return {
    audience,
    tlp,
    targeted: view.targeted,
    removalNotice: !legal && (audience !== null || view.removedPassages.length + view.removedSections.length > 0),
    hiddenSections: view.hiddenSections,
    removedSections: legal ? view.removedSections : [],
    removedPassages: legal ? view.removedPassages.length : 0,
  };
}

export function exportFilename(caseNumber: unknown, audience: string | null, tlp: string | null, version: unknown, extension: 'pdf' | 'docx' = 'pdf'): string {
  const safe = (v: unknown) => String(v ?? '').replace(/[^A-Za-z0-9._+-]+/g, '-').slice(0, 80);
  return [
    safe(caseNumber),
    isAudience(audience) ? AUDIENCE_LABELS[audience] : 'Complet',
    ...(isTlpLevel(tlp) ? [`TLP-${tlpLabel(tlp)}`] : []),
    `v${safe(version)}`,
  ].join('_') + `.${extension}`;
}

const normalize = (s: string): string => s.toLowerCase().replace(/\[([.:@])\]/g, '$1').replace(/hxxp/g, 'http');

interface Citations { keys: Set<string>; text: string; lines: string[]; incomplete: boolean }

const MAX_DEPTH = 64;
const IOC_MENTIONS = new Set(['ip', 'domain', 'url', 'hash_md5', 'hash_sha1', 'hash_sha256']);

// Reads the raw nodes: the rendering reader stops at size limits, which would hide citations.
function collectCitations(roots: unknown[], labels: string[] = []): Citations {
  const keys = new Set<string>();
  const strings: string[] = [];
  const lines: string[] = [...labels];
  strings.push(...labels);
  let incomplete = false;
  const cite = (type: unknown, id: unknown) => { if (typeof type === 'string' && typeof id === 'string') keys.add(`${type}:${id.toLowerCase()}`); };
  const readValue = (value: any, depth = 0): void => {
    if (typeof value === 'string') strings.push(value);
    else if (value !== null && typeof value === 'object') {
      if (depth > MAX_DEPTH) { incomplete = true; return; }
      if (!Array.isArray(value)) cite(value.t, value.id);
      Object.values(value).forEach((v) => readValue(v, depth + 1));
    }
  };
  const visit = (node: any, depth: number): void => {
    if (depth > MAX_DEPTH) { incomplete = true; return; }
    if (node instanceof Y.XmlText) {
      const ops = node.toDelta() as { insert?: unknown; attributes?: unknown }[];
      const line = ops.map((op) => (typeof op.insert === 'string' ? op.insert : ' ')).join('');
      strings.push(line);
      lines.push(line);
      ops.forEach((op) => readValue(op.attributes));
      return;
    }
    if (!(node instanceof Y.XmlElement)) return;
    const attrs = node.getAttributes() as Record<string, any>;
    readValue(attrs);
    for (const written of [attrs.texte, attrs.legende, attrs.title]) if (typeof written === 'string') lines.push(written);
    if (node.nodeName === 'mention') cite(IOC_MENTIONS.has(attrs.type) ? 'ioc' : attrs.type, attrs.id);
    else if (node.nodeName === 'blocSource') cite(attrs.type, attrs.type === 'evenement' ? attrs.ref?.id : attrs.ref);
    // The content of an analysis is stored outside the document and is not searched.
    else if (node.nodeName === 'blocAnalyse') incomplete = true;
    node.toArray().forEach((child) => visit(child, depth + 1));
  };
  roots.forEach((root) => visit(root, 0));
  return { keys, text: normalize(strings.join('\n')), lines, incomplete };
}

function readDoc<T>(ydoc: Uint8Array, read: (doc: Y.Doc) => T): T {
  const doc = new Y.Doc();
  try {
    Y.applyUpdate(doc, ydoc);
    migrerBrouillon(doc);
    return read(doc);
  } finally {
    doc.destroy();
  }
}

const sectionNodes = (doc: Y.Doc, section: string): unknown[] => doc.getXmlFragment(FRAGMENT(section)).toArray();

const sectionTitle = (doc: Y.Doc, section: string): string[] => {
  const title = EXTRA_KEYS.includes(section) ? doc.getMap('meta').get(sectionTitleKey(section)) : undefined;
  return typeof title === 'string' ? [title] : [];
};

// A title that the filtered document no longer carries was withheld.
function withheldTitles(view: ExportView, source: Y.Doc): string[] {
  return readDoc(view.ydoc, (filtered) => EXTRA_KEYS.flatMap((s) => (filtered.getMap('meta').has(sectionTitleKey(s)) ? [] : sectionTitle(source, s))));
}

function removedCitations(view: ExportView): Citations {
  return readDoc(view.sourceYdoc, (doc) => collectCitations(ALL_SECTION_KEYS.flatMap((section) => {
    const nodes = sectionNodes(doc, section);
    if (view.excludedSections.includes(section)) return nodes;
    return view.removedPassages.filter((p) => p.section === section).map((p) => nodes[p.position]);
  }), withheldTitles(view, doc)));
}

const keptCitations = (view: ExportView): Citations => readDoc(view.ydoc, (doc) => collectCitations(ALL_SECTION_KEYS.flatMap((s) => sectionNodes(doc, s)), ALL_SECTION_KEYS.flatMap((s) => sectionTitle(doc, s))));

// Short lines and lone indicators are too common to mean that restricted text was copied.
const REPEATED_TEXT_MIN = 20;
const REPEATED_WORDS_MIN = 3;
const isComparable = (line: string): boolean => line.length >= REPEATED_TEXT_MIN && line.split(' ').length >= REPEATED_WORDS_MIN;

const comparable = (lines: string[]): string[] => lines.map((l) => normalize(l.replace(INVISIBLES_RE, ' ')).replace(/\s+/g, ' ').trim());

// Concurrent edits or a plain-text copy can leave restricted text outside its passage.
function repeatedText(view: ExportView, removed: Citations): { total: number; sections: string[] } {
  const removedLines = comparable(removed.lines).filter(isComparable);
  if (removedLines.length === 0) return { total: 0, sections: [] };
  const removedText = removedLines.join('\n');
  const sections: string[] = [];
  let total = 0;
  readDoc(view.ydoc, (doc) => {
    for (const section of ALL_SECTION_KEYS) {
      const kept = comparable(collectCitations(sectionNodes(doc, section), sectionTitle(doc, section)).lines).filter(isComparable);
      const keptText = kept.join('\n');
      const found = kept.filter((l) => removedText.includes(l)).length || removedLines.filter((l) => keptText.includes(l)).length;
      if (found > 0) { total += found; sections.push(section); }
    }
  });
  return { total, sections };
}

const WORD = /[\p{L}\p{N}_-]/u;

// A longer value must not count as a citation: 10.0.0.12 does not cite 10.0.0.1.
export function citesExactly(text: string, value: string): boolean {
  const ipv6 = value.split(':').length > 2;
  for (let i = text.indexOf(value); i >= 0; i = text.indexOf(value, i + 1)) {
    const end = i + value.length;
    const joinedBefore = WORD.test(text[i - 1] ?? ' ') || text[i - 1] === '.' || (ipv6 && text[i - 1] === ':');
    const joinedAfter = WORD.test(text[end] ?? ' ') || ((text[end] === '.' || (ipv6 && text[end] === ':')) && WORD.test(text[end + 1] ?? ' '));
    if (!joinedBefore && !joinedAfter) return true;
  }
  return false;
}

type Row = Record<string, any>;
export interface AnnexItem { type: 'evenement' | 'ioc' | 'preuve'; id: string; label: string }

function annexItems(view: ExportView, removed: Citations, data: Record<string, Row[]>, activeSections: Set<string>): { items: AnnexItem[]; incomplete: boolean } {
  const kept = keptCitations(view);
  const has = (s: string) => activeSections.has(s);
  const findings = has('hayabusa') || has('sigma') || has('yara');
  const printed: Row[] = [
    ...(has('iocs') ? data.iocs : []),
    ...(has('evidence') || has('custody') ? data.evidence : []),
    ...(has('timeline') ? [...data.bookmarks, ...data.pins, ...data.notes] : []),
    ...(has('killchain') ? data.bookmarks.filter((b) => b.mitre_tactic) : []),
    ...(has('dfiq') ? data.dfiqRows : []),
    ...(has('workflow') ? data.steps : []),
    ...(has('mitre') ? data.mitre : []),
    ...(findings ? [...data.hayabusa, ...data.sigma, ...data.yara] : []),
  ];
  const printedText = normalize(printed.map((row) => JSON.stringify(Object.values(row))).join('\n').replace(/\\\\/g, '\\'));
  const items: AnnexItem[] = [];

  const rows = (list: Row[], type: 'ioc' | 'preuve', inAnnex: boolean, names: (r: Row) => unknown[]) => {
    for (const row of list) {
      const id = String(row.id).toLowerCase();
      const labels = names(row).filter((v): v is string => typeof v === 'string' && v !== '');
      // Very short values would match ordinary words.
      const values = labels.filter((v) => v.length >= 4).map(normalize);
      const key = `${type}:${id}`;
      if (!removed.keys.has(key) && !values.some((v) => removed.text.includes(v))) continue;
      if (kept.keys.has(key) || values.some((v) => citesExactly(kept.text, v))) continue;
      if (inAnnex || values.some((v) => printedText.includes(v))) items.push({ type, id: String(row.id), label: labels[0] ?? id });
    }
  };
  rows(data.iocs, 'ioc', has('iocs'), (r) => [r.value]);
  rows(data.evidence, 'preuve', has('evidence') || has('custody'), (r) => [r.original_filename, r.name]);

  for (const key of removed.keys) {
    if (!key.startsWith('evenement:') || kept.keys.has(key)) continue;
    const id = key.slice('evenement:'.length);
    const row = printed.find((r) => r.artifact_ref === `evt:${id}`) ?? (findings ? data.hayabusa.find((r) => r.id === id) : undefined);
    if (row) items.push({ type: 'evenement', id, label: String(row.title || row.note || row.rule_title || `Événement ${id}`) });
  }

  items.sort((a, b) => `${a.type}:${a.id}`.localeCompare(`${b.type}:${b.id}`));
  return { items, incomplete: removed.incomplete };
}

// `data` may be null when the filter removed nothing.
export function removalReport(view: ExportView, data: Record<string, Row[]> | null, activeSections: Set<string>, templateRevisionId: string | null) {
  const bySection: Record<string, number> = {};
  for (const p of view.removedPassages) bySection[p.section] = (bySection[p.section] ?? 0) + 1;
  const nothingRemoved = view.removedPassages.length === 0 && view.removedSections.length === 0;
  const removed = nothingRemoved ? null : removedCitations(view);
  const { items, incomplete } = nothingRemoved || !data ? { items: [], incomplete: false } : annexItems(view, removed as Citations, data, activeSections);
  const repeated = removed ? repeatedText(view, removed) : { total: 0, sections: [] };
  const audience = view.target.audience ?? 'full';
  const digest = createHash('sha256').update(JSON.stringify({
    audience,
    tlp: view.target.tlp,
    template_revision_id: templateRevisionId,
    removed_sections: view.removedSections,
    removed_passages: bySection,
    items: items.map((i) => [i.type, i.id]),
    incomplete,
    repeated_text: repeated,
  }), 'utf8').digest('hex');
  return {
    audience,
    tlp: view.target.tlp,
    report_tlp: view.reportTlp,
    template_revision_id: templateRevisionId,
    removed_sections: view.removedSections,
    removed_passages: { total: view.removedPassages.length, by_section: bySection },
    annex_items: { total: items.length, items: items.slice(0, ANNEX_ITEMS_LISTED_MAX), digest, ...(incomplete ? { incomplete: true } : {}) },
    repeated_text: repeated,
  };
}
