import * as Y from 'yjs';
import { AUDIENCES, arePassageAttributesValid, isValidAudienceList, TLP_LEVELS } from './reportAudienceModel';
import type { TlpLevel } from './reportAudienceModel';
import { brouillonDepuisEtat } from './reportBrouillonEtat';
import { contenuCanonique, hashContenu } from './reportCanonique';
import { EXTRA_KEYS, INTERIM_KEY, INTERIM_SOURCE_META } from './reportCustomSections';
import { diffContenus, unitesDeSection } from './reportDiff';
import type { Unite } from './reportDiff';
import { CLES_SECTIONS } from './reportDraftMigration';
import { citesExactly } from './reportExportTarget';
import { FRAGMENT, INVISIBLES_RE } from './reportRichText';

type Queryable = { query: (sql: string, params?: unknown[]) => Promise<{ rows: any[]; rowCount?: number | null }> };

export const LINES_MAX = 40;
export const LINE_TEXT_MAX = 600;
// Characters read synchronously to look for indicators, about a second on a slow host.
const SCAN_BUDGET = 500_000_000;
const COMPARED = ['executive_summary', 'key_findings', 'recommendations'];
// Their text is a technical label that means nothing outside its block.
const SKIPPED_TYPES = new Set(['image', 'blocSource', 'blocAnalyse', 'pageBreak']);

export interface InterimExport { number: number; version_id: string; content_hash: string; created_at: Date }
export interface LineRestriction { audiences?: string; tlp?: TlpLevel }
export interface InterimLine {
  change?: 'added' | 'modified' | 'removed';
  section?: string;
  title?: string;
  text?: string;
  before?: string;
  ioc_type?: string;
  restriction: LineRestriction | null;
}
export interface InterimChanges {
  changed: InterimLine[];
  sections: InterimLine[];
  iocs: InterimLine[];
  recommendations: InterimLine[];
  omitted: { restricted: number; blocks: number; over_limit: number };
}
export type KnownIocs = ReadonlyMap<string, ReadonlySet<string>>;
export interface ConfirmedIoc { id: string; ioc_type: string; value: string }

export class InterimError extends Error {
  constructor(readonly status: number, readonly code: string, message: string, readonly details?: Record<string, unknown>) { super(message); }
}

type Scope = LineRestriction | null | 'withheld';

function combine(scopes: Scope[]): Scope {
  let audiences: string[] | null = null;
  let level = -1;
  for (const scope of scopes) {
    if (scope === 'withheld') return 'withheld';
    if (scope?.audiences) {
      const allowed: string[] = scope.audiences.split('+');
      audiences = audiences === null ? allowed : audiences.filter((a: string) => allowed.includes(a));
    }
    if (scope?.tlp) level = Math.max(level, TLP_LEVELS.indexOf(scope.tlp));
  }
  // No passage can say "nobody", so a line without a common audience is left out.
  if (audiences !== null && audiences.length === 0) return 'withheld';
  if (audiences === null && level < 0) return null;
  return { ...(audiences ? { audiences: audiences.join('+') } : {}), ...(level >= 0 ? { tlp: TLP_LEVELS[level] } : {}) };
}

function sectionScope(content: any, key: string): Scope {
  const value = content?.meta?.audiences?.[key];
  if (value === undefined) return null;
  return isValidAudienceList(value) ? { audiences: value } : 'withheld';
}

function unitScope(unit: Unite): Scope {
  if (!unit.restriction) return null;
  const attrs = Object.fromEntries(Object.entries(unit.restriction).filter(([, v]) => v !== null));
  return arePassageAttributesValid(attrs) ? (attrs as LineRestriction) : 'withheld';
}

const clean = (text: string): string => text.replace(INVISIBLES_RE, '').replace(/\s+/g, ' ').trim();
const shorten = (text: string): string => {
  const chars = Array.from(text);
  return chars.length > LINE_TEXT_MAX ? `${chars.slice(0, LINE_TEXT_MAX - 1).join('')}…` : text;
};
// Stored nodes are nested JSON, which doubles each backslash once per level.
const searchable = (text: string): string => clean(text).toLowerCase().replace(/\[([.:@])\]/g, '$1').replace(/hxxp/g, 'http').replace(/\\+/g, '\\');

// Owner rule: an indicator the report never cites is announced to the technical audience and in the full report only.
const UNCITED: LineRestriction = { audiences: 'technical' };

interface Needle { id: string; value: string }
const needle = (ioc: ConfirmedIoc): Needle => ({ id: ioc.id.toLowerCase(), value: searchable(ioc.value) });
const mayCite = (text: string, n: Needle): boolean => text.includes(n.id) || (n.value !== '' && text.includes(n.value));

interface ReadUnit { unit: Unite; text: string; scope: Scope }
interface Read { content: any; floor: Scope; units: Map<string, ReadUnit[]>; interim: ReadUnit[] }
interface Place { scope: Scope; text: string; data: string; unprinted?: boolean }
type Group = Place;

function grouped(places: Place[]): Group[] {
  const groups = new Map<string, { scope: Scope; texts: string[]; data: string[] }>();
  for (const { scope, text, data } of places) {
    const key = JSON.stringify(scope);
    if (!groups.has(key)) groups.set(key, { scope, texts: [], data: [] });
    const group = groups.get(key)!;
    group.texts.push(text);
    group.data.push(data);
  }
  return [...groups.values()].map(({ scope, texts, data }) => ({ scope, text: searchable(texts.join('\n')), data: searchable(data.join('\n')) }));
}

const TITLED = EXTRA_KEYS.filter((key) => key !== INTERIM_KEY);
const placeOf = (u: ReadUnit): Place => ({ scope: u.scope, text: u.unit.texte, data: u.unit.cle });
const placesOf = (side: Read): Place[] => [
  ...[...side.units.values()].flat().map(placeOf),
  // The title of an empty section is not printed: it can restrict a text, never open one.
  ...TITLED.map((key) => ({ scope: titleScope(side, key), text: titleIn(side, key), data: '', unprinted: (side.units.get(key) ?? []).length === 0 }))
    .filter((place) => !place.unprinted || place.scope !== null),
];
const citations = (side: Read): Group[] => grouped(placesOf(side));
const sizeOf = (groups: Group[]): number => groups.reduce((n, g) => n + g.text.length + g.data.length, 0);

// Newest first. Successive reports repeat most of their text, and the newest copy decides, so older copies are not read again.
function citationsOf(sides: Read[]): Group[][] {
  const seen = new Set<string>();
  return sides.map((side) => {
    const fresh = placesOf(side).filter((p) => !seen.has(p.data || p.text));
    fresh.forEach((p) => seen.add(p.data || p.text));
    return grouped(fresh);
  });
}

// The stored nodes split a value at each change of style, so only the rendered text proves an exact citation.
const cites = (g: Group, n: Needle): boolean => g.data.includes(n.id) || (n.value !== '' && citesExactly(g.text, n.value));
const touches = (g: Group, n: Needle): boolean => mayCite(g.text, n) || mayCite(g.data, n);

// Only an exact citation opens an indicator; a looser match is enough to restrict it. The newest exact citation decides.
function iocScope(sides: Group[][], n: Needle, budget: { left: number }): Scope | 'uncited' {
  const scopes: Scope[] = [];
  let inReport = false;
  for (const [i, groups] of sides.entries()) {
    budget.left -= sizeOf(groups);
    if (groups.some((g) => g.scope === null && cites(g, n))) {
      if (i === 0 || scopes.length === 0) return null;
      break;
    }
    const restricting = groups.filter((g) => g.scope !== null && touches(g, n));
    if (i === 0) inReport = restricting.length > 0;
    scopes.push(...restricting.map((g) => g.scope));
    if (restricting.some((g) => cites(g, n))) break;
  }
  if (scopes.length === 0) return 'uncited';
  const scope = combine(scopes);
  return inReport || scope === 'withheld' || scope?.audiences ? scope : combine([scope, UNCITED]);
}

// An announced indicator comes back only for the readers who received an interim report without it.
function stillToAnnounce(scope: Scope, id: string, known: KnownIocs): Scope | undefined {
  const informed = [...known].filter(([, ids]) => ids.has(id)).map(([audience]) => audience);
  if (informed.length === 0) return scope;
  if (scope === 'withheld' || scope?.tlp) return undefined;
  const entitled: string[] = scope?.audiences ? scope.audiences.split('+') : [...AUDIENCES];
  // No restriction means "full report only", so a full report that lacks it is left to its annex.
  if (!entitled.some((audience) => known.has(audience) && !informed.includes(audience))) return undefined;
  const readers = entitled.filter((audience) => !informed.includes(audience));
  return readers.length === AUDIENCES.length ? scope : { audiences: readers.join('+') };
}

function read(canonical: string, floor: Scope = null): Read {
  const content = JSON.parse(canonical);
  const units: Read['units'] = new Map();
  let interim: ReadUnit[] = [];
  for (const [key, nodes] of content.sections as Array<[string, any[]]>) {
    const inherited = combine([floor, sectionScope(content, key)]);
    const list = unitesDeSection(nodes).map((unit) => ({ unit, text: clean(unit.texte), scope: combine([inherited, unitScope(unit)]) }));
    if (key === INTERIM_KEY) interim = list;
    else units.set(key, list);
  }
  return { content, floor, units, interim };
}

const titleIn = (side: Read, key: string): string => clean(String(side.content?.meta?.section_titles?.[key] ?? ''));
// The audience filter drops the title of a section when nothing readable is left in it.
function titleScope(side: Read, key: string, units: ReadUnit[] = side.units.get(key) ?? []): Scope {
  const own = combine([side.floor, sectionScope(side.content, key)]);
  const written = units.filter((u) => u.text !== '');
  const open = written.length === 0 || written.some((u) => !u.unit.restriction);
  return open ? own : combine([own, ...written.map((u) => u.scope)]);
}
const hasText = (side: Read, key: string): boolean => (side.units.get(key) ?? []).some((u) => u.text !== '') || titleIn(side, key) !== '';

// Unmarked text carried the level of its own report.
function higherTlp(earlier: unknown, current: unknown): Scope {
  const level = TLP_LEVELS.indexOf(earlier as TlpLevel);
  return level > TLP_LEVELS.indexOf(current as TlpLevel) ? { tlp: TLP_LEVELS[level] } : null;
}

const readEarlier = (canonical: string, current: Read): Read => read(canonical, higherTlp(JSON.parse(canonical).meta?.tlp, current.content.meta?.tlp));

function scopeByText(units: ReadUnit[] = []): Map<string, Scope> {
  const index = new Map<string, Scope>();
  for (const { text, scope } of units) index.set(text, index.has(text) ? combine([index.get(text)!, scope]) : scope);
  return index;
}

export function interimChanges(beforeCanonical: string, afterCanonical: string, iocs: ConfirmedIoc[], known: KnownIocs, older: string[] = []): InterimChanges {
  const after = read(afterCanonical);
  const before = readEarlier(beforeCanonical, after);
  const out: InterimChanges = { changed: [], sections: [], iocs: [], recommendations: [], omitted: { restricted: 0, blocks: 0, over_limit: 0 } };
  const add = (list: InterimLine[], line: Omit<InterimLine, 'restriction'>, scope: Scope): void => {
    if (scope === 'withheld') out.omitted.restricted += 1;
    else if (list.length >= LINES_MAX) out.omitted.over_limit += 1;
    else list.push({ ...line, restriction: scope });
  };

  const added = [...CLES_SECTIONS, ...EXTRA_KEYS].filter((key) => key !== INTERIM_KEY && key !== 'recommendations' && !hasText(before, key) && hasText(after, key));
  for (const key of added) {
    const title = titleIn(after, key);
    add(out.sections, { section: key, ...(title ? { title: shorten(title) } : {}) }, titleScope(after, key));
  }

  const anywhere = scopesByStart([after, before, ...older.map((c) => readEarlier(c, after))]);
  const diff = diffContenus(beforeCanonical, afterCanonical);
  for (const { cle, unites } of diff.sections) {
    if (!COMPARED.includes(cle) || added.includes(cle)) continue;
    const earlierScopes = scopeByText(before.units.get(cle));
    const currentScopes = scopeByText(after.units.get(cle));
    // The same words may sit in several places, or have moved to another section: the strictest one decides.
    const scopeOf = (...texts: string[]): Scope => combine(texts.flatMap((t) => [earlierScopes.get(t) ?? null, currentScopes.get(t) ?? null, anywhere.get(startOf(t)) ?? null]));
    for (const u of unites) {
      if (u.statut === 'identique') continue;
      const was = clean(u.avant ?? '');
      const now = clean(u.apres ?? '');
      if (was === now) continue;
      if (SKIPPED_TYPES.has(u.type)) { out.omitted.blocks += 1; continue; }
      const lines: Array<Omit<InterimLine, 'restriction'>> = [];
      if (u.statut === 'modifie') lines.push({ change: 'modified', text: now, before: was });
      else {
        if (was && !currentScopes.has(was)) lines.push({ change: 'removed', before: was });
        if (now && !earlierScopes.has(now)) lines.push({ change: 'added', text: now });
      }
      for (const line of lines) {
        const list = cle === 'recommendations' && line.change === 'added' ? out.recommendations : out.changed;
        add(list, {
          ...line, section: cle,
          ...(line.text ? { text: shorten(line.text) } : {}),
          ...(line.before ? { before: shorten(line.before) } : {}),
        }, scopeOf(...[line.text, line.before].filter((t): t is string => Boolean(t))));
      }
    }
  }

  // Units past the limit of the comparison are not listed anywhere else.
  if (diff.tronque) out.omitted.over_limit += 1;

  const informed = [...known.values()];
  const neverSeen = iocs.filter((ioc) => !informed.some((ids) => ids.has(ioc.id)));
  const partlySeen = iocs.filter((ioc) => informed.some((ids) => ids.has(ioc.id)) && informed.some((ids) => !ids.has(ioc.id)));
  const sides = citationsOf([after, before, ...older.map((c) => readEarlier(c, after))]);
  const budget = { left: SCAN_BUDGET };
  // Newest first, so that old indicators nobody can read never hide a recent one.
  const candidates = [...neverSeen.reverse(), ...partlySeen.reverse()];
  let compared = 0;
  while (compared < candidates.length && budget.left > 0) {
    const ioc = candidates[compared];
    compared += 1;
    const cited = iocScope(sides, needle(ioc), budget);
    const scope = stillToAnnounce(cited === 'uncited' ? UNCITED : cited, ioc.id, known);
    if (scope !== undefined) add(out.iocs, { text: shorten(clean(ioc.value)), ioc_type: ioc.ioc_type }, scope);
  }
  out.omitted.over_limit += candidates.length - compared;
  return out;
}

const covers = (scope: Scope, required: Scope): boolean => JSON.stringify(combine([scope, required])) === JSON.stringify(scope);
// A shorter text is too common to prove a copy, unless it is the whole value of a line.
const isTelling = (text: string): boolean => text.length >= 20 && text.split(' ').length >= 3;
const copies = (lines: string[], text: string): boolean => (isTelling(text)
  ? lines.some((l) => l.includes(text))
  : lines.some((l) => l === text || l.endsWith(`: ${text}`)));
const startOf = (text: string): string => searchable(shorten(text).replace(/…$/, ''));

const tooLong = (): InterimError => new InterimError(409, 'interim_section_too_long', 'La section « Ce qui a changé » est trop longue pour être vérifiée');
const CHECKS_MAX = 5_000_000;

// The newest report that holds a text decides who may read it.
function scopesByStart(sides: Read[], printedOnly = false): Map<string, Scope> {
  const decided = new Map<string, Scope>();
  const starts = new Map<string, string>();
  for (const side of sides) {
    const found = new Map<string, Scope>();
    for (const { text, scope, unprinted } of placesOf(side)) {
      if (printedOnly && unprinted) continue;
      const start = starts.get(text) ?? startOf(text);
      starts.set(text, start);
      if (start === '' || decided.has(start)) continue;
      const known = found.get(start);
      if (known === undefined) found.set(start, scope);
      else if (known !== null) found.set(start, scope === null ? null : combine([known, scope]));
    }
    found.forEach((scope, start) => decided.set(start, scope));
  }
  return decided;
}

// The section is a copy, so a restriction added to its source later does not reach it.
export function exposedLine(canonical: string, iocs: ConfirmedIoc[], history: string[] = [], known: KnownIocs = new Map()): string | null {
  const report = read(canonical);
  const title = titleIn(report, INTERIM_KEY);
  const places: Place[] = [
    ...report.interim.filter((u) => u.text !== '').map(placeOf),
    ...(title ? [{ scope: titleScope(report, INTERIM_KEY, report.interim), text: title, data: '' }] : []),
  ];
  if (places.length === 0) return null;
  const lines = places.map((place) => ({
    shown: shorten(clean(place.text)), scope: place.scope, group: grouped([place])[0], texts: [searchable(place.text), ...place.text.split('\n').map(searchable)],
  }));
  const whole = grouped(places.map((place) => ({ ...place, scope: null })))[0];
  const written = lines.map((l) => l.texts[0]).join('\n');

  const sides = [report, ...history.map((c) => readEarlier(c, report))];
  const scopes = scopesByStart(sides);
  const open = [...scopes].filter(([, scope]) => scope === null).map(([text]) => text);
  const restricted = scopes.size - open.length;
  let printed: [string, Scope][] | null = null;
  // The readers of a line may already read the same content in a wider passage of the report.
  const readInReport = (line: (typeof lines)[number], holds: (text: string) => boolean): boolean => {
    printed ??= [...scopesByStart([report], true)];
    checks += printed.length;
    if (checks > CHECKS_MAX) throw tooLong();
    return printed.some(([text, scope]) => holds(text) && covers(line.scope, scope));
  };
  // Or the line copies an older sentence that everyone could read.
  const copiesOpenText = (line: (typeof lines)[number], holds: (text: string) => boolean): boolean => {
    checks += open.length;
    return open.some((text) => {
      if (!holds(text)) return false;
      compared += line.texts[0].length * 2;
      if (checks > CHECKS_MAX || compared > SCAN_BUDGET) throw tooLong();
      return copies(line.texts, text);
    });
  };
  if (written.length * restricted + sizeOf([whole]) * iocs.length > SCAN_BUDGET) throw tooLong();
  const uncovered = new Map<string, typeof lines>();
  let checks = 0;
  let compared = 0;
  for (const [start, scope] of scopes) {
    if (scope === null || !written.includes(start)) continue;
    const key = JSON.stringify(scope);
    if (!uncovered.has(key)) uncovered.set(key, lines.filter((l) => !covers(l.scope, scope)));
    const suspects = uncovered.get(key)!;
    checks += suspects.length;
    for (const line of suspects) {
      if (checks > CHECKS_MAX) throw tooLong();
      if (!copies(line.texts, start)) continue;
      const holds = (text: string): boolean => text !== start && (isTelling(start) ? text.includes(start) : citesExactly(text, start));
      if (!readInReport(line, holds) && !copiesOpenText(line, holds)) return line.shown;
    }
  }

  const cited = iocs.map(needle).filter((n) => touches(whole, n));
  if (cited.length === 0) return null;
  const groups = citationsOf(sides);
  const budget = { left: SCAN_BUDGET };
  const informed = (['executive', 'legal'] as const).map((audience) => ({ audience, ids: new Set([...(known.get(audience) ?? [])].map((id) => id.toLowerCase())) }));
  for (const n of cited) {
    if (budget.left <= 0) throw tooLong();
    const found = iocScope(groups, n, budget);
    const readers = ['technical', ...informed.filter(({ ids }) => ids.has(n.id)).map(({ audience }) => audience)];
    if (found === 'uncited' && readers.length === AUDIENCES.length) continue;
    const required = found === 'uncited' ? { audiences: AUDIENCES.filter((a) => readers.includes(a)).join('+') } : found;
    const line = lines.find((l) => !covers(l.scope, required) && cites(l.group, n) && !(n.value !== '' && readInReport(l, (text) => citesExactly(text, n.value))));
    if (line) return line.shown;
  }
  return null;
}

export async function lastInterim(db: Queryable, caseId: string): Promise<InterimExport | null> {
  const { rows } = await db.query(
    'SELECT number, version_id, content_hash, created_at FROM report_interim_exports WHERE case_id = $1 ORDER BY number DESC LIMIT 1',
    [caseId],
  );
  return rows[0] ?? null;
}

export async function confirmedIocs(db: Queryable, caseId: string): Promise<ConfirmedIoc[]> {
  const { rows } = await db.query(
    'SELECT id::text AS id, ioc_type::text AS ioc_type, value FROM iocs WHERE case_id = $1 AND is_malicious = true ORDER BY created_at, id',
    [caseId],
  );
  return rows;
}

function interimSection(ydoc: Uint8Array): { source: number | null; text: string; title: string; canonical: string } {
  const doc = new Y.Doc();
  try {
    Y.applyUpdate(doc, ydoc);
    const source = doc.getMap('meta').get(INTERIM_SOURCE_META);
    const canonical = contenuCanonique(doc);
    const title = JSON.parse(canonical).meta?.section_titles?.[INTERIM_KEY];
    const nodes = doc.getXmlFragment(FRAGMENT(INTERIM_KEY)).length > 0
      ? unitesDeSection((JSON.parse(canonical).sections as Array<[string, any[]]>).find(([key]) => key === INTERIM_KEY)?.[1] ?? [])
      : [];
    return { source: Number.isInteger(source) ? (source as number) : null, text: nodes.map((u) => u.texte).join('\n'), title: clean(String(title ?? '')), canonical };
  } finally {
    doc.destroy();
  }
}

export type SectionState = 'not_needed' | 'ready' | 'missing' | 'outdated' | 'exposed' | 'too_long';

export interface InterimPlan { number: number; last: InterimExport | null; section: SectionState; line?: string }

// Newest first.
async function interimContents(db: Queryable, caseId: string): Promise<string[]> {
  const { rows } = await db.query(
    `SELECT v.contenu_canonique FROM report_interim_exports e
       JOIN report_versions v ON v.id = e.version_id AND v.case_id = e.case_id
      WHERE e.case_id = $1 ORDER BY e.number DESC`,
    [caseId],
  );
  return rows.map((row) => row.contenu_canonique);
}

const findExposedLine = async (db: Queryable, caseId: string, canonical: string): Promise<string | null> =>
  exposedLine(canonical, await confirmedIocs(db, caseId), await interimContents(db, caseId), await announcements(db, caseId));

const refuseExposed = (line: string): never => {
  throw new InterimError(409, 'interim_section_exposed', 'La section « Ce qui a changé » reprend un passage restreint sans sa restriction', { line });
};

export async function planInterim(db: Queryable, caseId: string, ydoc: Uint8Array): Promise<InterimPlan> {
  const last = await lastInterim(db, caseId);
  if (!last) return { number: 1, last, section: 'not_needed' };
  const { source, text, canonical } = interimSection(ydoc);
  // The same approved content keeps its number for every audience.
  if (hashContenu(canonical) === last.content_hash) return { number: last.number, last, section: 'not_needed' };
  const plan = { number: last.number + 1, last };
  if (clean(text) === '') return { ...plan, section: 'missing' };
  if (source !== last.number) return { ...plan, section: 'outdated' };
  try {
    const line = await findExposedLine(db, caseId, canonical);
    return line === null ? { ...plan, section: 'ready' } : { ...plan, section: 'exposed', line };
  } catch (err) {
    if (err instanceof InterimError && err.code === 'interim_section_too_long') return { ...plan, section: 'too_long' };
    throw err;
  }
}

// A plain final report may still print the section of an earlier interim report.
export async function requireSafeSection(db: Queryable, caseId: string, ydoc: Uint8Array): Promise<void> {
  const { text, title, canonical } = interimSection(ydoc);
  if (clean(text) === '' && title === '') return;
  const line = await findExposedLine(db, caseId, canonical);
  if (line !== null) refuseExposed(line);
}

export async function requireInterim(db: Queryable, caseId: string, ydoc: Uint8Array): Promise<number> {
  const { number, last, section, line } = await planInterim(db, caseId, ydoc);
  // Without a last interim report there is no section to compare; the text may still have been written by hand.
  if (section === 'not_needed') await requireSafeSection(db, caseId, ydoc);
  else if (section === 'exposed') refuseExposed(line ?? '');
  else if (section === 'too_long') throw tooLong();
  else if (section !== 'ready') {
    throw new InterimError(409, `interim_section_${section}`, 'La section « Ce qui a changé » doit être préparée depuis la dernière étape', { source: last?.number });
  }
  return number;
}

export async function prepareChanges(db: Queryable, caseId: string, ydoc: Uint8Array): Promise<{ source: { number: number; created_at: Date } } & InterimChanges> {
  const last = await lastInterim(db, caseId);
  if (!last) throw new InterimError(409, 'no_previous_interim', "Aucune étape n'a encore été exportée");
  const { canonical } = interimSection(ydoc);
  // The prepared lines are plain text: they would lose the marks of a pending suggestion or of unchecked AI text.
  if (/"suggestion":/.test(canonical)) throw new InterimError(409, 'pending_suggestions', 'Des suggestions sont en attente');
  if (Object.values(brouillonDepuisEtat(ydoc).iaNonValidee).some(Boolean)) throw new InterimError(409, 'unvalidated_ai', 'Des passages générés par IA ne sont pas validés');
  const [earlier, ...older] = await interimContents(db, caseId);
  if (!earlier) throw new InterimError(409, 'previous_interim_unreadable', "La dernière étape n'est plus lisible");
  return {
    source: { number: last.number, created_at: last.created_at },
    ...interimChanges(earlier, canonical, await confirmedIocs(db, caseId), await announcements(db, caseId), older),
  };
}

// An audience is a key as soon as it received one interim report, even without any indicator.
export async function announcements(db: Queryable, caseId: string): Promise<Map<string, Set<string>>> {
  const { rows } = await db.query('SELECT audience, ioc_ids FROM report_interim_announcements WHERE case_id = $1', [caseId]);
  const known = new Map<string, Set<string>>();
  for (const { audience, ioc_ids } of rows) known.set(audience, new Set([...(known.get(audience) ?? []), ...ioc_ids]));
  return known;
}

// An indicator confirmed after the section was prepared stays unannounced, so the next interim report offers it again.
export async function announcedIocs(db: Queryable, input: { caseId: string; audience: string; exported: Uint8Array; confirmed: ConfirmedIoc[]; annexPrinted: boolean }): Promise<string[]> {
  const known = (await announcements(db, input.caseId)).get(input.audience);
  if (!known && input.annexPrinted) return input.confirmed.map((i) => i.id);
  const report = read(interimSection(input.exported).canonical);
  // A first interim report has no such section for its readers, so its whole text announces.
  const groups = known ? grouped(report.interim.map(placeOf)) : [...citations(report), ...grouped(report.interim.map(placeOf))];
  const candidates = input.confirmed.filter((i) => !known?.has(i.id)).slice(0, Math.floor(SCAN_BUDGET / (1 + sizeOf(groups))));
  return candidates.filter((i) => groups.some((g) => cites(g, needle(i)))).map((i) => i.id);
}

// Runs with the insert of the report: a number exists only once its PDF does.
export async function recordInterim(db: Queryable, input: { caseId: string; number: number; versionId: string; contentHash: string; userId: string; audience: string; iocIds: string[] }): Promise<string[]> {
  const { rowCount } = await db.query(
    `INSERT INTO report_interim_exports (case_id, number, version_id, content_hash, created_by)
     SELECT $1, $2, $3, $4, $5
      WHERE $2 = 1 OR EXISTS (SELECT 1 FROM report_interim_exports WHERE case_id = $1 AND number = $2 - 1)
     ON CONFLICT (case_id, number) DO NOTHING`,
    [input.caseId, input.number, input.versionId, input.contentHash, input.userId],
  );
  if (rowCount !== 1) {
    // Another audience of the same approved content.
    const { rows } = await db.query('SELECT 1 FROM report_interim_exports WHERE case_id = $1 AND number = $2 AND content_hash = $3', [input.caseId, input.number, input.contentHash]);
    if (!rows[0]) throw new InterimError(409, 'interim_number_taken', "Une autre étape vient d'être exportée");
  }
  const { rows } = await db.query(
    'INSERT INTO report_interim_announcements (case_id, number, audience, ioc_ids) VALUES ($1, $2, $3, $4::uuid[]) RETURNING ioc_ids',
    [input.caseId, input.number, input.audience, input.iocIds],
  );
  return rows[0].ioc_ids;
}
