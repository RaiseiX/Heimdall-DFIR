export const TERM_MAX = 200;

const SKIPPED_RE = /[\p{M}\p{Cf}\p{Cc}\u034f\u115f\u1160\u17b4\u17b5\u3164\uffa0]/u;
const WORD_RE = /[\p{L}\p{N}]/u;

export interface PseudonymEntry { position: number; terms: string[] }
interface Units { chars: ArrayLike<string>; start: (i: number) => number; end: (i: number) => number }
interface TrieNode { next: Map<string, TrieNode>; label: string | null }
interface Match { start: number; end: number; label: string }
type Span = Record<string, any>;

export function pseudonymLabel(position: number): string {
  let letters = '';
  for (let n = position + 1; n > 0; n = Math.floor((n - 1) / 26)) letters = String.fromCharCode(65 + ((n - 1) % 26)) + letters;
  return `Utilisateur ${letters}`;
}

const FOLDED: Record<string, string> = {
  '\u2018': "'", '\u2019': "'", '\u02bc': "'", '\u00b4': "'", '`': "'",
  '\u2010': '-', '\u2011': '-', '\u2012': '-', '\u2013': '-', '\u2014': '-', '\u2212': '-',
  '\u0153': 'oe', '\u00e6': 'ae', '\u00f8': 'o', '\u0142': 'l', '\u0111': 'd', '\u00f0': 'd', '\u00fe': 'th', '\u00df': 'ss', '\u0131': 'i',
  '+': ' ',
};
const PLAIN_RE = /^[\t\n\r -~]*$/;
const FOLDED_RE = /[+`]/;
const ENCODED_RE = /[%+[\\`]/;
const TOKEN_RE = /((?:%[0-9a-f]{2})+)|\\u([0-9a-f]{4})|\[([.:@])\]/iy;

const utf8Length = (byte: number): number => (byte < 0x80 ? 1 : byte >> 5 === 6 ? 2 : byte >> 4 === 14 ? 3 : byte >> 3 === 30 ? 4 : 0);

function decodePercent(run: string, push: (char: string, length: number) => void): void {
  for (let i = 0; i < run.length;) {
    const size = utf8Length(parseInt(run.slice(i + 1, i + 3), 16)) * 3;
    const part = run.slice(i, i + size);
    let char: string | null = null;
    if (size > 0 && part.length === size) {
      try { char = decodeURIComponent(part); } catch { char = null; }
    }
    push(char ?? '%', char === null ? 1 : size);
    if (char === null) for (const c of run.slice(i + 1, i + 3)) push(c, 1);
    i += char === null ? 3 : size;
  }
}

// Every unit keeps its place in the original text, because normalizing and decoding change lengths.
function toUnits(text: string, decode: boolean): Units {
  if (PLAIN_RE.test(text) && !(decode ? ENCODED_RE : FOLDED_RE).test(text)) {
    return { chars: text.toLowerCase().replace(/[\t\n\r]/g, ' '), start: (i) => i, end: (i) => i + 1 };
  }
  const chars: string[] = [];
  const starts: number[] = [];
  const ends: number[] = [];
  let at = 0;
  const push = (source: string, length: number) => {
    const start = at;
    at += length;
    const folded = /\s/u.test(source) ? [' ']
      : Array.from((FOLDED[source] ?? source).normalize('NFKD').toLowerCase()).filter((c) => !SKIPPED_RE.test(c)).flatMap((c) => Array.from(FOLDED[c] ?? c));
    if (folded.length === 0 && ends.length > 0) ends[ends.length - 1] = at;
    for (const char of folded) {
      chars.push(char);
      starts.push(start);
      ends.push(at);
    }
  };
  while (at < text.length) {
    const first = text[at];
    if (decode && (first === '%' || first === '\\' || first === '[')) {
      TOKEN_RE.lastIndex = at;
      const token = TOKEN_RE.exec(text);
      if (token) {
        if (token[1]) decodePercent(token[1], push);
        else push(token[2] ? String.fromCharCode(parseInt(token[2], 16)) : token[3], token[0].length);
        continue;
      }
    }
    const char = String.fromCodePoint(text.codePointAt(at) as number);
    push(char, char.length);
  }
  return { chars, start: (i) => starts[i], end: (i) => ends[i] };
}

const normalize = (term: string, decode: boolean): string => Array.from(toUnits(term, decode).chars).join('').replace(/ +/g, ' ').trim();

export const normalizeTerm = (term: string): string => normalize(term, false);

export function createReplacer(entries: readonly PseudonymEntry[]) {
  const root: TrieNode = { next: new Map(), label: null };
  for (const { position, terms } of entries) {
    for (const normalized of terms.flatMap((term) => [normalize(term, false), normalize(term, true)])) {
      if (normalized === '') continue;
      let node = root;
      for (const char of normalized) {
        let child = node.next.get(char);
        if (!child) {
          child = { next: new Map(), label: null };
          node.next.set(char, child);
        }
        node = child;
      }
      node.label = pseudonymLabel(position);
    }
  }

  const splitsWord = (chars: ArrayLike<string>, i: number): boolean => {
    if (i <= 0 || i >= chars.length || !WORD_RE.test(chars[i - 1]) || !WORD_RE.test(chars[i])) return false;
    // In escaped text, the letter of \n, \r or \t belongs to the escape and not to the word.
    return !(i > 1 && chars[i - 2] === '\\' && 'nrt'.includes(chars[i - 1]));
  };

  function search(text: string, decode: boolean, firstOnly: boolean): Match[] {
    const { chars, start, end } = toUnits(text, decode);
    const found: Match[] = [];
    for (let i = 0; i < chars.length; i += 1) {
      let node = root.next.get(chars[i]);
      if (node && !splitsWord(chars, i)) {
        let best: Match | null = null;
        for (let j = i; node; node = node.next.get(chars[j])) {
          if (chars[j] === ' ') while (chars[j + 1] === ' ') j += 1;
          j += 1;
          if (node.label && !splitsWord(chars, j)) {
            best = { start: start(i), end: end(j - 1), label: node.label };
          }
          if (j >= chars.length) break;
        }
        if (best) {
          found.push(best);
          if (firstOnly) return found;
        }
      }
    }
    return found;
  }

  function find(text: string, firstOnly = false): Match[] {
    if (root.next.size === 0 || text === '') return [];
    const literal = search(text, false, firstOnly);
    if (firstOnly && literal.length > 0) return literal;
    // CORP\u123456 is an account and "\u00e9" is an escaped letter: only reading both ways finds every name.
    const all = /[%\\[]/.test(text)
      ? literal.concat(search(text, true, firstOnly)).sort((a, b) => a.start - b.start || b.end - a.end)
      : literal;
    // Overlapping names are replaced as one, so that no part of either is left.
    const merged: Match[] = [];
    for (const m of all) {
      const last = merged[merged.length - 1];
      if (last && m.start < last.end) last.end = Math.max(last.end, m.end);
      else merged.push({ ...m });
    }
    return merged;
  }

  function replace<T>(value: T): T {
    if (typeof value !== 'string') return value;
    let output = '';
    let at = 0;
    for (const m of find(value)) {
      output += value.slice(at, m.start) + m.label;
      at = m.end;
    }
    return (output + value.slice(at)) as unknown as T;
  }

  function replaceRun(run: Span[]): void {
    const matches = find(run.map((s) => s.text).join(''));
    if (matches.length === 0) return;
    let offset = 0;
    let first = 0;
    for (const span of run) {
      const from = offset;
      const to = from + span.text.length;
      offset = to;
      let output = '';
      let at = from;
      while (first < matches.length && matches[first].end <= from) first += 1;
      for (let n = first; n < matches.length && matches[n].start < to; n += 1) {
        const m = matches[n];
        output += span.text.slice(at - from, Math.max(m.start, from) - from);
        if (m.start >= from) output += m.label;
        at = Math.min(m.end, to);
      }
      span.text = output + span.text.slice(at - from);
    }
  }

  function replaceSpans<T>(spans: T): T {
    if (!Array.isArray(spans)) return spans;
    const copy: Span[] = spans.map((s) => (s && typeof s === 'object' ? { ...s } : s));
    let run: Span[] = [];
    const flush = () => { replaceRun(run); run = []; };
    for (const span of copy) {
      const hasText = span && typeof span === 'object' && typeof span.text === 'string';
      if (hasText && !span.mention && !span.note) {
        run.push(span);
        continue;
      }
      flush();
      if (hasText) span.text = replace(span.text);
      if (span && typeof span.note === 'string') span.note = replace(span.note);
    }
    flush();
    return copy as unknown as T;
  }

  return { replace, replaceSpans, matches: (text: unknown): boolean => typeof text === 'string' && find(text, true).length > 0 };
}
