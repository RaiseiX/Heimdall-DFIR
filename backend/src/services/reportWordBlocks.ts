import crypto from 'crypto';
import {
  AlignmentType, BorderStyle, Bookmark, DeletedTextRun, ExternalHyperlink, FootnoteReferenceRun, HeadingLevel, ImageRun, InsertedTextRun,
  LineRuleType, Paragraph, ShadingType, Table, TableCell, TableLayoutType, TableRow, TextRun, UnderlineType, VerticalAlign, WidthType,
} from 'docx';
import type { IParagraphOptions, IRunOptions, ParagraphChild } from 'docx';
import { POLICES } from './reportFonts';
import { LIMITES_CAPTURE, validerImage } from './reportIdentite';
import { analysisParts, AnalysisPart } from './reportAnalysisParts';

const {
  lignesSource, lienPermis, couleurSurlignage, largeursColonnes, porteeDe, natureDe, NATURES_PDF, CONFIANCES_PDF, CALLOUT_COLOURS,
} = require('./reportRichRenderer');
const { contenuStructureValide } = require('./reportAnalysesModele');
const { nettoyerTexteUnicode } = require('./reportTexte');

export type Block = Paragraph | Table;
export const AI_NOTE = "Passage proposé par une IA, non validé par l'analyste.";
export const BULLETS = 'report-bullets';
export const ORDERED = 'report-ordered';
export const LIST_LEVELS = 9;
export const REVISION_AUTHOR = 'Heimdall';

const MAX_IMAGES = 100;
// The whole file is built in memory, so embedded images are bounded by weight as well as by count.
const MAX_IMAGE_BYTES = 40 * 1024 * 1024;
const MAX_COLUMNS = 20;
const MAX_DATA_ROWS = 5000;
const MAX_DEPTH = 32;
const HTTP_LINK = /^https?:\/\/[^/\\\s]\S*$/i;
const HEX = /^#[0-9a-f]{6}$/i;
const ALIGNMENTS: Record<string, (typeof AlignmentType)[keyof typeof AlignmentType]> = {
  centre: AlignmentType.CENTER, droite: AlignmentType.RIGHT, justifie: AlignmentType.JUSTIFIED,
};
const IMAGE_ALIGNMENTS: Record<string, (typeof AlignmentType)[keyof typeof AlignmentType]> = { gauche: AlignmentType.LEFT, droite: AlignmentType.RIGHT };
const HEADINGS = [HeadingLevel.HEADING_2, HeadingLevel.HEADING_3, HeadingLevel.HEADING_4];

export const twips = (pt: number): number => Math.round(pt * 20);
export const halfPoints = (pt: number): number => Math.max(2, Math.round(pt * 2));
export const hex = (colour: unknown, fallback = '16181D'): string => (typeof colour === 'string' && HEX.test(colour) ? colour.slice(1).toUpperCase() : fallback);

// U+FFFE and U+FFFF are the only characters left by the shared cleaning that XML forbids; one of them makes Word reject the file.
export const clean = (text: unknown): string => nettoyerTexteUnicode(text).replace(/[\uFFFE\uFFFF]/g, '');

const BUILT_IN_FONTS: Record<string, string> = { Helvetica: 'Arial', Courier: 'Courier New' };
export function fontFamily(pdfName: unknown): string {
  const name = String(pdfName ?? '');
  const key = name.split(':')[0];
  if (Object.prototype.hasOwnProperty.call(POLICES, key)) return POLICES[key].famille;
  return BUILT_IN_FONTS[name.split('-')[0]] ?? 'Arial';
}

export interface Caption { label: string; anchor: string }
export interface Frame { width: number; indent: number }
interface Inline { bold?: boolean; italics?: boolean; colour?: string; size?: number }

export class WordContext {
  readonly footnotes: Record<string, { children: Paragraph[] }> = {};
  readonly captions: Caption[] = [];
  suggestions = new Set<string>();
  aiMarked = false;
  private headings = [0, 0, 0];
  private section: number | null = null;
  private counters = { note: 0, figure: 0, table: 0, image: 0, imageBytes: 0, revision: 0, list: 0, anchor: 0 };

  constructor(readonly style: any, readonly options: { numberedHeadings: boolean; revisionDate: string; pageHeight: number }) {}

  enterSection(number: number | null): void {
    if (this.section !== number) this.headings = [0, 0, 0];
    this.section = number;
  }

  headingPrefix(level: number): string {
    if (!this.options.numberedHeadings) return '';
    const rank = level - 1;
    this.headings[rank] += 1;
    this.headings.fill(0, rank + 1);
    for (let i = 0; i < rank; i += 1) this.headings[i] ||= 1;
    return `${this.headings.slice(0, level).join('.')} `;
  }

  next(counter: 'note' | 'figure' | 'table' | 'revision' | 'list' | 'anchor'): number {
    this.counters[counter] += 1;
    return this.counters[counter];
  }

  takeImage(bytes: number): boolean {
    const { image, imageBytes } = this.counters;
    if (image >= MAX_IMAGES || imageBytes + bytes > MAX_IMAGE_BYTES) return false;
    this.counters.image += 1;
    this.counters.imageBytes += bytes;
    return true;
  }
}

export function textRuns(text: unknown, options: Omit<IRunOptions, 'text' | 'children'> = {}): TextRun[] {
  return clean(text).split('\n').map((line, i) => new TextRun({ ...options, text: line, ...(i > 0 ? { break: 1 } : {}) }));
}

export function spacing(style: any, { before = 0, after = style.espaceBloc, size = style.taille }: { before?: number; after?: number; size?: number } = {}) {
  return { before: twips(before), after: twips(after), line: twips(size * (style.interligneFacteur || 1.3)), lineRule: LineRuleType.AT_LEAST };
}

export function line(ctx: WordContext, text: unknown, { bold, italics, secondary, size, code, after, keepNext, frame }: { bold?: boolean; italics?: boolean; secondary?: boolean; size?: number; code?: boolean; after?: number; keepNext?: boolean; frame?: Frame } = {}): Paragraph {
  const { style } = ctx;
  return new Paragraph({
    spacing: spacing(style, { size: size ?? style.taille, ...(after === undefined ? {} : { after }) }),
    keepNext,
    ...(frame?.indent ? { indent: { left: twips(frame.indent) } } : {}),
    children: textRuns(text, {
      bold, italics,
      ...(size ? { size: halfPoints(size) } : {}),
      ...(secondary ? { color: hex(style.couleurs.secondaire) } : {}),
      ...(code ? { font: fontFamily(style.polices.code) } : {}),
    }),
  });
}

function runOptions(ctx: WordContext, span: any, inline: Inline): IRunOptions {
  const { style } = ctx;
  const highlight = couleurSurlignage(span, style);
  const colour = highlight ? hex(highlight.texte) : inline.colour;
  const ai = style.iaItalique && span.ia !== undefined;
  return {
    bold: Boolean(span.bold || inline.bold),
    italics: Boolean(span.italic || inline.italics || ai),
    strike: Boolean(span.strike),
    ...(span.underline ? { underline: { type: UnderlineType.SINGLE } } : {}),
    ...(span.superscript ? { superScript: true } : {}),
    ...(span.subscript ? { subScript: true } : {}),
    ...(span.code ? { font: fontFamily(style.polices.code), size: halfPoints(Math.min(inline.size ?? style.taille, style.tailleCode + 1)) } : inline.size ? { size: halfPoints(inline.size) } : {}),
    ...(colour ? { color: colour } : {}),
    ...(highlight ? { shading: { type: ShadingType.CLEAR, color: 'auto', fill: hex(highlight.couleur) } } : {}),
  };
}

function footnote(ctx: WordContext, text: string): FootnoteReferenceRun {
  const id = ctx.next('note');
  ctx.footnotes[id] = { children: [new Paragraph({ children: [new TextRun(' '), ...textRuns(text, { size: halfPoints(7.5) })] })] };
  return new FootnoteReferenceRun(id);
}

function revision(ctx: WordContext, span: any, options: IRunOptions): ParagraphChild {
  ctx.suggestions.add(typeof span.suggestionId === 'string' ? span.suggestionId : `no-id-${ctx.suggestions.size}`);
  const tracked = { ...options, text: clean(span.text).replace(/\n/g, ' '), id: ctx.next('revision'), author: REVISION_AUTHOR, date: ctx.options.revisionDate };
  return span.suggestion === 'ajout' ? new InsertedTextRun(tracked) : new DeletedTextRun(tracked);
}

export function inlineRuns(ctx: WordContext, spans: any[] | undefined, inline: Inline = {}): ParagraphChild[] {
  const children: ParagraphChild[] = [];
  for (const span of spans ?? []) {
    if (!span) continue;
    if (typeof span.note === 'string' && span.note) {
      if (typeof span.appel === 'string' && span.appel) children.push(...textRuns(span.appel, inline.size ? { size: halfPoints(inline.size) } : {}));
      children.push(footnote(ctx, span.note));
      continue;
    }
    if (span.text === undefined || span.text === '') continue;
    const options = runOptions(ctx, span, inline);
    if (span.suggestion === 'ajout' || span.suggestion === 'retrait') {
      children.push(revision(ctx, span, options));
      continue;
    }
    const trusted = typeof span.link === 'string' && HTTP_LINK.test(span.link) && lienPermis(span.link, ctx.style);
    if (trusted) {
      const link = { ...options, color: hex(ctx.style.couleurs.lien), underline: { type: UnderlineType.SINGLE } };
      children.push(new ExternalHyperlink({ link: clean(span.link), children: textRuns(span.text, link) }));
    } else children.push(...textRuns(span.text, options));
  }
  return children;
}

const box = (colour: string) => {
  const side = { style: BorderStyle.SINGLE, size: 6, color: colour, space: 6 };
  return { top: side, bottom: side, left: side, right: side };
};
const isAi = (ctx: WordContext, block: any): boolean => ctx.style.iaItalique && block?.type === 'paragraph' && (block.spans ?? []).some((s: any) => s?.ia !== undefined && s.text);

function paragraph(ctx: WordContext, block: any, frame: Frame, extra: Partial<IParagraphOptions> = {}, listItem = false, prefix = ''): Paragraph[] {
  const { style } = ctx;
  const written = (block.spans ?? []).some((s: any) => s?.text || s?.note);
  const nature = written ? natureDe(block) : null;
  const common: Partial<IParagraphOptions> = { ...(frame.indent ? { indent: { left: twips(frame.indent) } } : {}), ...extra };
  const out: Paragraph[] = [];
  const label: TextRun[] = [];
  if (nature) {
    const confidence = nature !== 'constat' && Object.prototype.hasOwnProperty.call(CONFIANCES_PDF, block.confiance) ? ` · confiance ${CONFIANCES_PDF[block.confiance]}` : '';
    label.push(new TextRun({ text: NATURES_PDF[nature], bold: true, size: 15 }), new TextRun({ text: `${confidence}${listItem ? ' : ' : ''}`, size: 15, color: hex(style.couleurs.secondaire) }));
    if (!listItem) out.push(new Paragraph({ ...common, keepNext: true, spacing: spacing(style, { after: 1, size: 7.5 }), children: label }));
  }
  out.push(new Paragraph({
    spacing: spacing(style),
    ...(ALIGNMENTS[block.alignement] ? { alignment: ALIGNMENTS[block.alignement] } : {}),
    ...common,
    // A list item keeps its label on its own line, after the bullet.
    children: [...(prefix ? textRuns(prefix) : []), ...(listItem ? label : []), ...inlineRuns(ctx, block.spans, { italics: nature === 'hypothese' })],
  }));
  return out;
}

function heading(ctx: WordContext, block: any): Paragraph {
  const { style } = ctx;
  const level = style.tailleTitres[block.level] ? block.level : 3;
  const colour = style.couleursTitres?.[level];
  const inline: Inline = { bold: style.grasTitres ? style.grasTitres[level] !== false : true, size: style.tailleTitres[level], ...(colour ? { colour: hex(colour) } : {}) };
  return new Paragraph({
    heading: HEADINGS[level - 1],
    keepNext: true,
    spacing: spacing(style, { before: style.espaceTitre, size: style.tailleTitres[level] }),
    ...(ALIGNMENTS[block.alignement] ? { alignment: ALIGNMENTS[block.alignement] } : {}),
    children: inlineRuns(ctx, [{ text: ctx.headingPrefix(level) }, ...(block.spans ?? [])], inline),
  });
}

function list(ctx: WordContext, block: any, frame: Frame, depth: number, level: number): Block[] {
  const { style } = ctx;
  const task = block.type === 'taskList';
  const instance = ctx.next('list');
  const inner: Frame = { indent: frame.indent + style.retrait, width: Math.max(40, frame.width - style.retrait) };
  return (block.items ?? []).flatMap((item: any) => {
    const [first, ...rest] = task ? item.blocs ?? [] : item ?? [];
    const lead = first?.type === 'paragraph' ? first : { type: 'paragraph', spans: [] };
    const others = first && lead !== first ? [first, ...rest] : rest;
    const hanging = { left: twips(inner.indent), hanging: twips(style.retrait) };
    // The box is written as text: a content control would lock the line for some editors.
    const prefix = task ? (item.checked ? '☒  ' : '☐  ') : '';
    const numbering = task ? {} : { numbering: { reference: block.type === 'orderedList' ? ORDERED : BULLETS, level: Math.min(level, LIST_LEVELS - 1), instance } };
    return [
      ...paragraph(ctx, lead, inner, { indent: hanging, ...numbering }, true, prefix),
      ...blocks(ctx, others, inner, depth + 1, level + 1),
    ];
  });
}

function cellOf(children: Block[], width: number, options: { fill?: string; span?: number; colour?: string; padding?: number } = {}): TableCell {
  const side = { style: BorderStyle.SINGLE, size: 6, color: options.colour ?? 'D7DCE4' };
  const padding = twips(options.padding ?? 4);
  // Word refuses a cell that does not end with a paragraph.
  const content = children.length === 0 || children[children.length - 1] instanceof Table ? [...children, new Paragraph({})] : children;
  return new TableCell({
    children: content,
    width: { size: twips(width), type: WidthType.DXA },
    ...(options.span && options.span > 1 ? { columnSpan: options.span } : {}),
    verticalAlign: VerticalAlign.TOP,
    margins: { top: padding, bottom: padding, left: padding, right: padding },
    borders: { top: side, bottom: side, left: side, right: side },
    ...(options.fill ? { shading: { type: ShadingType.CLEAR, color: 'auto', fill: options.fill } } : {}),
  });
}

function framed(rows: TableRow[], widths: number[], indent = 0): Block[] {
  return [
    new Table({
      rows,
      columnWidths: widths.map(twips),
      width: { size: twips(widths.reduce((a, w) => a + w, 0)), type: WidthType.DXA },
      layout: TableLayoutType.FIXED,
      ...(indent ? { indent: { size: twips(indent), type: WidthType.DXA } } : {}),
    }),
    // Two adjacent tables would be merged by Word.
    new Paragraph({ spacing: { before: 0, after: 0, line: 120, lineRule: LineRuleType.EXACT } }),
  ];
}

const panel = (children: Block[], frame: Frame, options: Parameters<typeof cellOf>[2]): Block[] =>
  framed([new TableRow({ children: [cellOf(children, frame.width, options)] })], [frame.width], frame.indent);

function caption(ctx: WordContext, kind: 'Figure' | 'Tableau', number: number, text: string): Paragraph {
  const anchor = `caption_${ctx.next('anchor')}`;
  ctx.captions.push({ label: `${kind} ${number} : ${text.trim()}`, anchor });
  const color = hex(ctx.style.couleurs.secondaire);
  return new Paragraph({
    spacing: spacing(ctx.style, { after: 3 }),
    keepNext: kind === 'Tableau',
    children: [new Bookmark({ id: anchor, children: [new TextRun({ text: `${kind} ${number} : `, bold: true, color }), ...textRuns(text, { color })] })],
  });
}

function table(ctx: WordContext, block: any, frame: Frame): Block[] {
  const { style } = ctx;
  const rows: any[] = block.rows ?? [];
  const spanOf = (row: any, i: number, max: number): number => porteeDe(row, i, max);
  const n = Math.min(MAX_COLUMNS, rows.reduce((max, row) => Math.max(max, (row.cells ?? []).reduce((sum: number, _: unknown, i: number) => sum + spanOf(row, i, MAX_COLUMNS), 0)), 0));
  if (n === 0) return block.tronque ? [truncated(ctx)] : [];
  const widths: number[] = largeursColonnes(rows, n, frame.width, block.largeurs);
  const text = typeof block.legende === 'string' ? clean(block.legende) : '';
  const headers = rows.findIndex((row) => !row.header);
  const built = rows.map((row, index) => {
    const cells: TableCell[] = [];
    let column = 0;
    for (let i = 0; i < (row.cells ?? []).length && column < n; i += 1) {
      const span = Math.min(spanOf(row, i, n), n - column);
      const fill = couleurSurlignage({ highlight: row.fonds?.[i] }, style);
      const width = widths.slice(column, column + span).reduce((a, w) => a + w, 0);
      const children = [new Paragraph({ keepNext: Boolean(row.header), spacing: spacing(style, { after: 0 }), children: inlineRuns(ctx, row.cells[i], { bold: row.header, ...(fill ? { colour: hex(fill.texte) } : {}) }) })];
      cells.push(cellOf(children, width, { span, padding: style.margeCellule, fill: fill ? hex(fill.couleur) : row.header ? hex(style.couleurs.fond) : undefined }));
      column += span;
    }
    if (column < n) cells.push(cellOf([], widths.slice(column).reduce((a, w) => a + w, 0), { span: n - column }));
    return new TableRow({ children: cells, cantSplit: true, tableHeader: headers > 0 && index < headers });
  });
  return [
    ...(block.legende ? captionFor(ctx, 'table', text) : []),
    ...framed(built, widths, frame.indent),
    ...(block.tronque ? [truncated(ctx)] : []),
  ];
}

function captionFor(ctx: WordContext, counter: 'table' | 'figure', text: string): Paragraph[] {
  const number = ctx.next(counter);
  return text ? [caption(ctx, counter === 'table' ? 'Tableau' : 'Figure', number, text)] : [];
}

const truncated = (ctx: WordContext): Paragraph => line(ctx, '[texte tronqué]', { italics: true, secondary: true });

export function dataTable(ctx: WordContext, headers: string[] | null, rows: unknown[][], widths: number[], frame: Frame): Block[] {
  const shown = rows.slice(0, MAX_DATA_ROWS);
  const cell = (value: unknown) => [{ text: value === null || value === undefined ? '' : String(value) }];
  const printed = table(ctx, {
    rows: [...(headers ? [{ header: true, cells: headers.map(cell) }] : []), ...shown.map((row) => ({ header: false, cells: row.map(cell) }))],
    largeurs: widths.map((w) => (w * frame.width) / widths.reduce((a, x) => a + x, 0) / 0.75),
  }, frame);
  const left = rows.length - shown.length;
  return left > 0 ? [...printed, line(ctx, `… et ${left} autres lignes, présentes dans le PDF mais pas dans ce fichier.`, { italics: true, secondary: true })] : printed;
}

function analysisPart(ctx: WordContext, part: AnalysisPart, frame: Frame): Block[] {
  if (part.kind === 'line') return [line(ctx, part.text, { bold: part.bold, secondary: part.secondary, after: 2, keepNext: part.bold })];
  if (part.kind === 'table') return dataTable(ctx, part.headers, part.rows, part.widths, frame);
  return [
    line(ctx, part.title, { bold: true, after: 2, keepNext: true }),
    line(ctx, part.note, { secondary: true, after: 2, keepNext: true }),
    ...dataTable(ctx, ['Niveau', 'Nombre'], part.rows.map((r) => [r.label, r.count]), [200, 80], { ...frame, width: Math.min(frame.width, 280) }),
  ];
}

function analysis(ctx: WordContext, block: any, frame: Frame): Block[] {
  const a = block.analyse;
  if (!a || !contenuStructureValide(a.type, a.contenu)) throw new Error('Frozen analysis missing or invalid in the export');
  return analysisParts(a).flatMap((part) => analysisPart(ctx, part, frame));
}

function source(ctx: WordContext, block: any, frame: Frame): Block[] {
  const lines: any[] = block.bloc && typeof block.bloc === 'object' ? lignesSource(block.bloc) : [];
  if (lines.length === 0) return [];
  const { style } = ctx;
  const children = lines.map((l) => line(ctx, l.t, { bold: l.g, secondary: l.s, code: l.code, size: l.code ? style.tailleCode : 9, after: 0 }));
  return panel(children, frame, { fill: hex(style.couleurs.fond), padding: style.margeCode });
}

function image(ctx: WordContext, block: any, frame: Frame): Block[] {
  const { style } = ctx;
  const text = typeof block.legende === 'string' ? clean(block.legende) : '';
  const number = text ? ctx.next('figure') : 0;
  const digest = typeof block.sha256 === 'string' && /^[0-9a-f]{64}$/.test(block.sha256) ? block.sha256.slice(0, 16) : '';
  const missing = (message: string): Block[] => panel([
    line(ctx, message, { italics: true, secondary: true, after: 0 }),
    ...(digest ? [line(ctx, `SHA-256 ${digest}`, { secondary: true, code: true, size: 7, after: 0 })] : []),
  ], frame, {});
  if (block.etat === 'limite') return missing('[Image non dessinée : limite atteinte]');
  const bytes = block.octets;
  if (!Buffer.isBuffer(bytes) || crypto.createHash('sha256').update(bytes).digest('hex') !== block.sha256) return missing('[Image indisponible]');
  const checked = validerImage(bytes, LIMITES_CAPTURE);
  if (!checked.ok) return missing('[Image indisponible]');
  if (!ctx.takeImage(bytes.length)) return missing('[Image non dessinée : limite atteinte]');
  const percent = Number.isInteger(block.largeur) && block.largeur >= 10 && block.largeur <= 100 ? block.largeur : 100;
  const wanted = (frame.width * percent) / 100;
  const scale = Math.min(wanted / checked.largeur, (ctx.options.pageHeight * 0.85) / checked.hauteur);
  return [
    new Paragraph({
      alignment: IMAGE_ALIGNMENTS[block.alignement] ?? AlignmentType.CENTER,
      keepNext: true,
      spacing: { before: 0, after: 120 },
      children: [new ImageRun({
        type: checked.type === 'image/png' ? 'png' : 'jpg',
        data: bytes,
        transformation: { width: Math.max(1, Math.round((checked.largeur * scale * 96) / 72)), height: Math.max(1, Math.round((checked.hauteur * scale * 96) / 72)) },
        altText: { name: number ? `Figure ${number}` : 'Illustration', description: text.trim(), title: '' },
      })],
    }),
    ...(text ? [caption(ctx, 'Figure', number, text)] : []),
    line(ctx, `Illustration fournie par l'analyste, pas une pièce à conviction · SHA-256 ${digest}`, { secondary: true, size: 7 }),
  ];
}

function code(ctx: WordContext, block: any, frame: Frame): Block[] {
  const { style } = ctx;
  const run = { font: fontFamily(style.polices.code), size: halfPoints(style.tailleCode), noProof: true };
  const children = textRuns(String(block.text ?? '').replace(/\r\n?/g, '\n'), run);
  return panel([new Paragraph({ spacing: { before: 0, after: 0 }, children })], frame, { fill: hex(style.couleurs.fond), padding: style.margeCode });
}

function callout(ctx: WordContext, block: any, frame: Frame, depth: number): Block[] {
  const { style } = ctx;
  const colour = hex(block.tone === 'accent' ? style.accent : CALLOUT_COLOURS[block.tone], hex(style.couleurs.secondaire));
  const inner = { indent: 0, width: Math.max(40, frame.width - 16) };
  const title = block.title ? [new Paragraph({ keepNext: true, spacing: spacing(style), children: textRuns(block.title, { bold: true, color: colour }) })] : [];
  return panel([...title, ...blocks(ctx, block.blocs, inner, depth + 1)], frame, { colour, padding: 8 });
}

function quote(ctx: WordContext, block: any, frame: Frame, depth: number): Block[] {
  const { style } = ctx;
  const inner = { indent: frame.indent + style.retraitCitation, width: Math.max(40, frame.width - style.retraitCitation) };
  const border = { left: { style: BorderStyle.SINGLE, size: 16, color: hex(style.couleurs.citation), space: 8 } };
  return (block.blocs ?? []).flatMap((child: any) => (child?.type === 'paragraph' ? paragraph(ctx, child, inner, { border }) : blocks(ctx, [child], inner, depth + 1)));
}

export function blocks(ctx: WordContext, list_: any[] | undefined, frame: Frame, depth = 0, level = 0): Block[] {
  if (depth > MAX_DEPTH) return [truncated(ctx)];
  const { style } = ctx;
  const out: Block[] = [];
  let previousAi = false;
  for (const block of list_ ?? []) {
    if (!block) continue;
    const ai = isAi(ctx, block);
    if (ai) {
      ctx.aiMarked = true;
      const border = box('8790A1');
      const indent = { left: twips(frame.indent + 7), right: twips(7) };
      if (!previousAi) out.push(new Paragraph({ border, indent, keepNext: true, spacing: spacing(style, { after: 0, size: 8 }), children: textRuns(AI_NOTE, { size: 16, color: hex(style.couleurs.secondaire) }) }));
      out.push(...paragraph(ctx, block, frame, { border, indent }));
      previousAi = true;
      continue;
    }
    previousAi = false;
    switch (block.type) {
      case 'paragraph': out.push(...paragraph(ctx, block, frame)); break;
      case 'heading': out.push(heading(ctx, block)); break;
      case 'bulletList':
      case 'orderedList':
      case 'taskList': out.push(...list(ctx, block, frame, depth, level)); break;
      case 'blockquote': out.push(...quote(ctx, block, frame, depth)); break;
      case 'callout': out.push(...callout(ctx, block, frame, depth)); break;
      case 'codeBlock': out.push(...code(ctx, block, frame)); break;
      case 'table': out.push(...table(ctx, block, frame)); break;
      case 'tronque': out.push(truncated(ctx)); break;
      case 'pageBreak': out.push(new Paragraph({ pageBreakBefore: true })); break;
      case 'removedPassage': out.push(line(ctx, 'Passage non communiqué', { italics: true, secondary: true })); break;
      case 'image': out.push(...image(ctx, block, frame)); break;
      case 'blocSource': out.push(...source(ctx, block, frame)); break;
      case 'blocAnalyse': out.push(...analysis(ctx, block, frame)); break;
      default: break;
    }
  }
  return out;
}
