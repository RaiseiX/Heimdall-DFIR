import {
  AlignmentType, BorderStyle, Document, Footer, Header, HeadingLevel, HorizontalPositionRelativeFrom, ImageRun, InternalHyperlink, LevelFormat,
  Packer, PageNumber, Paragraph, SectionType, ShadingType, TabStopType, TableOfContents, TextRun, TextWrappingType, VerticalPositionRelativeFrom,
} from 'docx';
import type { ISectionOptions, ParagraphChild } from 'docx';
import {
  AI_NOTE, Block, BULLETS, Frame, LIST_LEVELS, ORDERED, WordContext, blocks, clean, dataTable, fontFamily, halfPoints, hex, line, spacing, textRuns, twips,
} from './reportWordBlocks';
import { remplirChamps } from './reportChamps';
import { Geometrie, geometrie, mmVersPt } from './reportGeometrie';
import { couleurDeFond, couleurTexteSur, validerImage } from './reportIdentite';
import { contexteDeBase, estPersonnalise, infosGarde } from './reportRenduModele';
import { sectionsDuModele } from './reportSectionsModele';
import { EXTRA_KEYS as STORED_EXTRA_KEYS, INTERIM_KEY, UNTITLED_SECTION, orderSections } from './reportCustomSections';
import { CLES_SECTIONS } from './reportDraftMigration';
import { POLICES } from './reportFonts';
import { retirerMetadonnees } from './reportImages';

const renderer = require('./reportRenderer');
const { STYLE_BLOCS, aNature, LEGENDE_NATURE } = require('./reportRichRenderer');
const { libellesNarratif } = require('./reportNarrative');
const { integrityLabel, integritySummary, formatUtcDateTime } = require('./reportIntegrity');
const { neutraliserModeleContenu } = require('./reportExportNeutralisation');
const { TACTICS, weightedCoverage, blindSpots } = require('./killChain');

export const DOCX_MIME = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';
export const WORKING_COPY = 'Copie de travail.';
const WORKING_COPY_NOTICE = ' Ce fichier peut être modifié. Le document de référence est le PDF exporté depuis Heimdall.';
const EXTRA_KEYS = STORED_EXTRA_KEYS.filter((key) => key !== INTERIM_KEY);
const HEX = /^#[0-9a-f]{6}$/i;
const LINE_COLOUR = 'D7DCE4';
const MAX_LOGOS = 8;
const EMU_PER_PT = 12700;

const object = (v: unknown): Record<string, any> | null => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, any>) : null);
const bounded = (v: unknown, min: number, max: number, fallback: number): number => (typeof v === 'number' && Number.isFinite(v) ? Math.min(Math.max(v, min), max) : fallback);

class Report {
  readonly ctx: WordContext;
  readonly geo: Geometrie;
  readonly frame: Frame;
  readonly accent: string;
  readonly custom: boolean;
  readonly content: any;
  readonly settings: Record<string, boolean>;
  body: Block[] = [];

  constructor(readonly d: any, readonly images: Map<string, Buffer>) {
    this.content = d.neutralisation && d.modeleContenu ? neutraliserModeleContenu(d.modeleContenu, d.neutralisation.confiance) : d.modeleContenu;
    this.custom = estPersonnalise(this.content);
    this.accent = typeof d.accentColor === 'string' && HEX.test(d.accentColor) && d.accentColor.toLowerCase() !== '#00d4ff' ? d.accentColor : '#6E56CF';
    this.geo = geometrie(this.content);
    this.frame = { width: this.geo.CW, indent: 0 };
    this.settings = renderer.reglagesDe(d);
    const style = {
      ...(d.styleBlocs || STYLE_BLOCS), accent: this.accent, confiance: d.neutralisation?.confiance || { domaines: [], plages: [] },
    };
    const now: Date = d.maintenant instanceof Date ? d.maintenant : new Date();
    this.ctx = new WordContext(style, { numberedHeadings: this.settings.titres_numerotes, revisionDate: now.toISOString().slice(0, 19) + 'Z', pageHeight: this.geo.BOTTOM - this.geo.TOP });
  }

  add(...items: Block[]): void { this.body.push(...items); }

  note(text: string | null, options: { secondary?: boolean; size?: number; keepNext?: boolean } = {}): void {
    if (text) this.add(line(this.ctx, text, { secondary: options.secondary !== false, size: options.size ?? 8.5, keepNext: options.keepNext }));
  }

  title(text: string, number: number | null = null): void {
    if (number !== null) this.ctx.enterSection(number);
    const label = clean(text).trim() || UNTITLED_SECTION;
    this.add(new Paragraph({ heading: HeadingLevel.HEADING_1, children: textRuns(number === null ? label : `${number}. ${label}`) }));
  }

  label(text: string): void {
    this.add(new Paragraph({ keepNext: true, spacing: spacing(this.ctx.style, { before: 8 }), children: textRuns(text, { bold: true, color: hex(this.accent) }) }));
  }

  written(key: string, content: any[]): void {
    const { ctx, d } = this;
    const pending = Boolean(d.iaNonValidee?.[key]);
    ctx.style.iaItalique = pending;
    ctx.aiMarked = false;
    this.add(...blocks(ctx, content, this.frame));
    // Text drafted by the AI can also sit in a list or a table, where the passage itself carries no frame.
    if (pending && (!ctx.aiMarked || hasUnframedAi(content))) this.note(AI_NOTE);
    ctx.style.iaItalique = false;
  }

  table(headers: string[], rows: unknown[][], widths: number[]): void {
    this.add(...dataTable(this.ctx, headers, rows, widths, this.frame));
  }

  aiWarning(): void { this.note(renderer.aiWarningText(this.d)); }
  removed(): void { this.note('Section non communiquée'); }
}

function hasUnframedAi(content: any[]): boolean {
  const search = (v: any, depth: number): boolean => {
    if (!v || typeof v !== 'object' || depth > 32) return false;
    if (typeof v.text === 'string' && v.ia !== undefined) return true;
    return (Array.isArray(v) ? v : Object.values(v)).some((x) => typeof x === 'object' && search(x, depth + 1));
  };
  return content.some((block) => block?.type !== 'paragraph' && search(block, 0));
}

function executive(r: Report, skipText: boolean): void {
  const { d } = r;
  const suggestions = Number.isInteger(d.suggestionsEnAttente) ? d.suggestionsEnAttente : renderer.compterSuggestionsRendues(d);
  r.title('Synthèse exécutive', 1);
  if (suggestions > 0) r.note(`Contient ${suggestions} suggestion${suggestions > 1 ? 's' : ''} en attente, affichée${suggestions > 1 ? 's' : ''} en suivi des modifications.`);
  for (const { text, secondary } of renderer.distributionNotices(d)) r.note(text, { secondary: Boolean(secondary) });
  const f = renderer.executiveFigures(d);
  r.table(['Niveau de menace', 'Preuves analysées', 'IOC malveillants', 'Techniques ATT&CK', 'Détections'],
    [[`${f.level} (${f.score}/100)`, (d.evidence || []).length, f.malIocs, (d.mitre || []).length, f.totalFindings]], [1, 1, 1, 1, 1]);
  r.label('Distribution par sévérité');
  r.table(Object.keys(f.counts).map((k) => k.charAt(0) + k.slice(1).toLowerCase()), [Object.values(f.counts)], [1, 1, 1, 1]);
  if (f.tactics.length) {
    r.label(`Couverture ATT&CK · ${f.tactics.length} tactique(s)`);
    r.add(line(r.ctx, f.tactics.join(', ')));
  }
  const content = skipText ? null : renderer.blocsDe(d, 'executive_summary');
  if (content) {
    r.label(libellesNarratif(d.narrativeOrigine).synthese);
    r.written('executive_summary', content);
    r.aiWarning();
  }
  if (!skipText && renderer.isRemovedSection(d, 'executive_summary')) r.removed();
}

const NARRATIVE_KEYS = ['key_findings', 'ioc_analysis', 'mitre_analysis', 'timeline_narrative'];

function builtInText(r: Report, first: number): number {
  const { d } = r;
  let n = first;
  const labels = libellesNarratif(d.narrativeOrigine);
  const parts = NARRATIVE_KEYS.filter((key) => renderer.blocsDe(d, key) || renderer.isRemovedSection(d, key));
  if (parts.length) {
    r.title(labels.titre, n++);
    r.note(labels.intro);
    r.aiWarning();
    for (const key of parts) {
      if (renderer.isRemovedSection(d, key)) r.removed();
      else { r.label(renderer.LIBELLE_CLE[key]); r.written(key, d.blocs[key]); }
    }
  }
  if (renderer.isRemovedSection(d, 'analyst_note')) r.removed();
  if (d.noteBlocs?.length) {
    r.title("Note de l'analyste", n++);
    r.written('analyst_note', d.noteBlocs);
  }
  const present = [...CLES_SECTIONS, ...EXTRA_KEYS.filter((key) => renderer.extraBlocks(d, key))];
  for (const key of orderSections(d.sectionOrder, present).filter((k: string) => EXTRA_KEYS.includes(k))) {
    r.title(d.sectionTitles?.[key] || UNTITLED_SECTION, n++);
    r.written(key, renderer.extraBlocks(d, key));
    r.aiWarning();
  }
  return n;
}

function templateText(r: Report, number: number): number {
  const { d } = r;
  const sections = sectionsDuModele(r.content);
  const known = new Set(sections.map((s) => s.cle));
  const added = EXTRA_KEYS.filter((key) => !known.has(key) && renderer.extraBlocks(d, key)).map((cle) => ({ cle, titre: '', obligatoire: false, reliee: true }));
  let entries: any[] = [...sections, ...added];
  if (d.sectionOrder) {
    const byKey = new Map(entries.map((s) => [s.cle, s]));
    entries = orderSections(d.sectionOrder, [...byKey.keys()], new Set(entries.filter((s) => !s.reliee).map((s) => s.cle))).map((key: string) => byKey.get(key));
  }
  r.ctx.enterSection(number);
  let printed = false;
  entries.forEach((s) => {
    const extra = s.reliee && EXTRA_KEYS.includes(s.cle);
    const title = extra ? d.sectionTitles?.[s.cle] || s.titre || UNTITLED_SECTION : s.titre;
    if (s.reliee && renderer.isHiddenSection(d, s.cle)) {
      if (!extra && renderer.isRemovedSection(d, s.cle)) r.removed();
      return;
    }
    const content = s.reliee ? renderer.blocsDeCle(d, s.cle) : null;
    if (!content && !(s.reliee ? s.obligatoire : s.texte_fixe)) return;
    r.title(title);
    if (content) { r.written(s.cle, content); printed = true; }
    else if (s.reliee) r.note(renderer.MENTION_VIDE);
    else r.add(line(r.ctx, s.texte_fixe));
  });
  if (printed) r.aiWarning();
  const others = CLES_SECTIONS.filter((key) => key !== 'executive_summary' && !known.has(key) && (renderer.blocsDeCle(d, key) || renderer.isRemovedSection(d, key)));
  if (!others.length) return number;
  r.title('Autres sections', number);
  for (const key of others) {
    if (renderer.isRemovedSection(d, key)) r.removed();
    else { r.label(renderer.LIBELLE_CLE[key] || key); r.written(key, renderer.blocsDeCle(d, key)); }
  }
  return number + 1;
}

const upper = (v: unknown, fallback: string): string => String(v || fallback).toUpperCase();

function mitre(r: Report, n: number): boolean {
  const rows = r.d.mitre || [];
  if (!rows.length) return false;
  r.title('Techniques MITRE ATT&CK', n);
  r.table(['Tactique', 'Technique', 'Nom'], rows.map((x: any) => [x.tactic || 'Autre', x.technique_id || '—', x.technique_name || x.technique || '']), [140, 90, 270]);
  return true;
}

function killChain(r: Report, n: number): boolean {
  const items = (r.d.bookmarks || []).filter((b: any) => b.mitre_tactic);
  if (!items.length) return false;
  const coverage = weightedCoverage(items);
  r.title('Kill Chain ATT&CK', n);
  r.note(`${coverage.covered}/${coverage.total} tactiques couvertes par les éléments analysés, présentées dans l'ordre du cycle d'attaque MITRE ATT&CK.`, { keepNext: true });
  r.table(['Tactique', 'Élément', 'Technique', 'Confiance', 'Importance'],
    TACTICS.flatMap((tactic: string) => items.filter((x: any) => x.mitre_tactic === tactic).map((x: any) => [tactic, renderer.short(x.title || '', 78), x.mitre_technique, x.confidence, x.significance ? renderer.short(x.significance, 108) : ''])), [100, 150, 65, 65, 120]);
  const gaps = blindSpots(items);
  if (gaps.length) r.note(`Zones aveugles, sans aucun élément : ${gaps.join(', ')}`);
  return true;
}

function workflow(r: Report, n: number): boolean {
  const steps = r.d.steps || [];
  if (!steps.length) return false;
  r.title("Avancement de l'investigation", n);
  r.note(`${steps.filter((s: any) => s.status === 'done').length}/${steps.length} étape(s) terminée(s).`, { keepNext: true });
  r.table(['Phase', 'Étape', 'Statut'], steps.map((s: any) => [renderer.PHASE_LABEL[s.phase] || s.phase, renderer.short(s.title || '', 96), upper(s.status, 'todo')]), [130, 290, 80]);
  return true;
}

function dfiq(r: Report, n: number): boolean {
  const scenarios = r.d.dfiq || [];
  if (!scenarios.length) return false;
  r.title('Scénarios DFIQ', n);
  r.note(`${scenarios.length} scénario(s) DFIQ traité(s) pour ce cas, questions répondues uniquement.`);
  for (const scenario of scenarios) {
    r.label(scenario.scenario_title || 'Scénario');
    for (const q of scenario.questions) {
      r.add(line(r.ctx, q.text, { bold: true, after: 2, keepNext: Boolean(q.note) }));
      if (q.note) r.add(line(r.ctx, renderer.short(q.note, 130), { italics: true }));
      if (q.evidence?.length) r.note(`Preuves : ${q.evidence.join(', ')}`);
    }
  }
  return true;
}

function findings(r: Report, n: number): boolean {
  const { hayabusa = [], sigma = [], yara = [] } = { hayabusa: r.d.hayabusa || [], sigma: r.d.sigma || [], yara: r.d.yara || [] };
  if (!hayabusa.length && !sigma.length && !yara.length) return false;
  r.title('Détections & alertes', n);
  if (hayabusa.length) {
    r.label(`Hayabusa · Sigma EVTX (${hayabusa.length})`);
    r.table(['Niveau', 'Règle', 'Date', 'Hôte', 'Tactiques'],
      hayabusa.map((h: any) => [upper(h.level, '—'), h.rule_title || h.description || 'Détection', h.timestamp ? renderer.fmtDate(h.timestamp) : '', h.host_name, h.tactics]), [60, 190, 90, 80, 80]);
  }
  if (sigma.length) {
    r.label(`Sigma Threat Hunting (${sigma.length})`);
    r.table(['Règle', 'Sévérité', 'Correspondances'], sigma.map((s: any) => [s.rule_name, upper(s.severity, 'info'), s.match_count || 0]), [310, 90, 100]);
  }
  if (yara.length) {
    r.label(`Correspondances YARA (${yara.length})`);
    r.table(['Règle', 'Preuve', 'Chaînes'], yara.slice(0, 60).map((y: any) => [y.rule_name, y.evidence_name || '—', y.match_count || 0]), [220, 200, 80]);
  }
  return true;
}

function iocs(r: Report, n: number): boolean {
  const rows = r.d.iocs || [];
  if (!rows.length) return false;
  r.title('Indicateurs de compromission', n);
  r.table(['Type', 'Valeur', 'Verdict'], rows.map((i: any) => [upper(i.ioc_type || i.type, '—'), i.value, i.is_malicious ? 'MALVEILLANT' : 'SUSPECT']), [80, 330, 90]);
  return true;
}

function timeline(r: Report, n: number): boolean {
  const items = renderer.analystTimeline(r.d, r.accent);
  r.title(`Chronologie de l'analyste (${items.length})`, n);
  if (!items.length) r.note('Aucun événement repéré (bookmark, épingle ou note) pour ce cas.');
  else {
    r.table(['Date', 'Type', 'Élément', 'Référence', 'Auteur'],
      items.map((i: any) => [i.t ? renderer.fmtDate(i.t) : '—', i.kind, [renderer.short(i.title || '', 92), i.desc ? renderer.short(i.desc, 112) : ''].filter(Boolean).join('\n'), i.tech, i.who]), [90, 60, 210, 70, 70]);
  }
  return true;
}

function evidence(r: Report, n: number): boolean {
  const rows = r.d.evidence || [];
  const labels = rows.map((e: any) => e.integrity || integrityLabel(e, null));
  r.title('Preuves & chaîne de custody', n);
  r.note(`${rows.length} preuve(s) collectée(s), dont ${rows.filter((e: any) => e.is_highlighted).length} mise(s) en évidence. ${integritySummary(labels)}`, { keepNext: rows.length > 0 });
  if (rows.length) {
    r.table(['Preuve', 'Empreintes', 'Intégrité'], rows.map((e: any, i: number) => [
      [e.name, upper(e.evidence_type, '—'), ...(e.is_highlighted ? ['Preuve clé'] : [])].join('\n'),
      [`SHA256 ${e.hash_sha256 || '—'}`, `SHA1 ${e.hash_sha1 || '—'}`, `MD5 ${e.hash_md5 || '—'}`].join('\n'),
      `${labels[i].text}\nAjouté ${formatUtcDateTime(e.created_at)}`,
    ]), [130, 240, 130]);
  }
  return true;
}

function dataSections(r: Report, first: number): number {
  const active: Set<string> = r.d.activeSections || new Set();
  const has = (...keys: string[]): boolean => keys.some((k) => active.has(k));
  let n = first;
  for (const [wanted, draw] of [
    [has('mitre'), mitre], [has('killchain'), killChain], [has('workflow'), workflow], [has('dfiq'), dfiq],
    [has('hayabusa', 'sigma', 'yara'), findings], [has('iocs'), iocs], [has('timeline'), timeline], [has('evidence', 'custody'), evidence],
  ] as Array<[boolean, (report: Report, number: number) => boolean]>) if (wanted && draw(r, n)) n += 1;
  return n;
}

function annexes(r: Report, first: number): void {
  const { d } = r;
  let n = first;
  if (d.sources?.length) {
    r.title('Sources', n++);
    r.note("Chaque renvoi [n] du rapport renvoie à la ligne correspondante. Nom, empreinte SHA-256 et type de preuve : vérifiés dans la base du dossier au moment de la génération. Paramètres du renvoi : saisis par l'analyste, non vérifiés contre les données.", { keepNext: true });
    r.table(['Renvoi', 'Preuve', 'SHA-256', 'Paramètres du renvoi'], d.sources.map((s: any) => [
      `[${s.n}]`, [s.preuve, renderer.STATUT_SOURCE[s.statut], s.type].filter(Boolean).join('\n'), s.statut === 'resolue' ? s.sha256 || 'non enregistré' : '', s.element,
    ]), [45, 150, 195, 110]);
  }
  const lines = d.mentionsAnnexe?.lignes;
  if (!Array.isArray(lines) || !lines.length) return;
  const shown = lines.slice(0, renderer.MENTIONS_ANNEXE_MAX);
  const others = Math.max(0, Number(d.mentionsAnnexe.autres) || 0) + lines.length - shown.length;
  r.title('Annexe : éléments du dossier mentionnés', n);
  r.note(`État vérifié dans la base du dossier le ${formatUtcDateTime(d.mentionsAnnexe.verifieLe)} à la génération. Le contenu versionné n'est pas modifié.`, { keepNext: true });
  r.table(['Élément', 'Type', 'État'], shown.map((l: any) => [l.libelle, l.type, l.etat]), [260, 100, 140]);
  if (others > 0) r.note(`… et ${others} autres mentions, non vérifiées`);
}

type Variant = 'garde' | 'corps' | 'annexes';

const pageOf = (r: Report, variant: Variant): Record<string, any> | null => object(object(object(r.content?.identite)?.pages)?.[variant]);

function band(r: Report, variant: Variant, position: 'entete' | 'pied'): Record<string, any> | null {
  return object(pageOf(r, variant)?.[position]) ?? (variant === 'annexes' ? object(pageOf(r, 'corps')?.[position]) : null);
}

const bandHeight = (value: Record<string, any> | null): number => (value ? mmVersPt(bounded(value.hauteur_mm, 0, 80, 0)) : 0);

function fields(r: Report, text: string, options: object): TextRun[] {
  const base: any = { ...contexteDeBase(r.d, r.content, 'brouillon'), diffusion: 'Copie de travail', page: '', pages: '' };
  return text.split(/(\{\{pages?\}\})/).filter(Boolean).map((part) => {
    if (part === '{{page}}') return new TextRun({ ...options, children: [PageNumber.CURRENT] });
    if (part === '{{pages}}') return new TextRun({ ...options, children: [PageNumber.TOTAL_PAGES] });
    return new TextRun({ ...options, text: clean(remplirChamps(part, base)) });
  });
}

function bandParagraph(r: Report, value: Record<string, any> | null, position: 'entete' | 'pied'): Paragraph[] {
  if (!value || !bandHeight(value)) return [];
  const { geo } = r;
  const fill = couleurDeFond(value.fond);
  const text = object(value.texte) || {};
  const zones = object(value.zones) || {};
  const size = bounded(text.taille_pt, 6, 14, 8);
  const font = typeof text.police === 'string' && Object.prototype.hasOwnProperty.call(POLICES, text.police) ? { font: POLICES[text.police].famille } : {};
  const options = { ...font, size: halfPoints(size), color: hex(typeof text.couleur === 'string' ? text.couleur : couleurTexteSur(fill)) };
  const rule = bounded(value.filet_pt, 0, 3, 0);
  const children: TextRun[] = [];
  ['gauche', 'centre', 'droite'].forEach((zone, i) => {
    if (i > 0) children.push(new TextRun({ text: '\t' }));
    if (typeof zones[zone] === 'string' && zones[zone]) children.push(...fields(r, zones[zone], options));
  });
  return [new Paragraph({
    children,
    tabStops: [{ type: TabStopType.CENTER, position: twips(geo.CW / 2) }, { type: TabStopType.RIGHT, position: twips(geo.CW) }],
    ...(fill ? { shading: { type: ShadingType.CLEAR, color: 'auto', fill: hex(fill) } } : {}),
    ...(rule > 0 ? { border: { [position === 'entete' ? 'bottom' : 'top']: { style: BorderStyle.SINGLE, size: Math.max(2, Math.round(rule * 8)), color: LINE_COLOUR, space: 4 } } } : {}),
  })];
}

function floatingImage(bytes: Buffer | undefined, box: { x: number; y: number; width: number; height?: number }, behind = false): ParagraphChild[] {
  if (!bytes) return [];
  const checked = validerImage(bytes);
  if (!checked.ok) return [];
  const scale = Math.min(box.width / checked.largeur, box.height ? box.height / checked.hauteur : Infinity);
  const width = checked.largeur * scale;
  const height = checked.hauteur * scale;
  return [new ImageRun({
    type: checked.type === 'image/png' ? 'png' : 'jpg',
    data: retirerMetadonnees(bytes, checked.type),
    transformation: { width: Math.max(1, Math.round((width * 96) / 72)), height: Math.max(1, Math.round((height * 96) / 72)) },
    altText: { name: 'Logo', description: '', title: '' },
    floating: {
      horizontalPosition: { relative: HorizontalPositionRelativeFrom.PAGE, offset: Math.round((box.x + (box.height ? (box.width - width) / 2 : 0)) * EMU_PER_PT) },
      verticalPosition: { relative: VerticalPositionRelativeFrom.PAGE, offset: Math.round((box.y + (box.height ? (box.height - height) / 2 : 0)) * EMU_PER_PT) },
      behindDocument: behind,
      wrap: { type: TextWrappingType.NONE },
    },
  })];
}

function pictures(r: Report, variant: Variant): ParagraphChild[] {
  const { geo, images } = r;
  const own = pageOf(r, variant)?.logos;
  const inherited = variant === 'annexes' ? pageOf(r, 'corps')?.logos : null;
  const logos: any[] = Array.isArray(own) && own.length ? own : Array.isArray(inherited) ? inherited : [];
  const cover = variant === 'garde' ? object(object(pageOf(r, 'garde')?.garde)?.fond) : null;
  const backgrounds = (['entete', 'pied'] as const).flatMap((position) => {
    const value = band(r, variant, position);
    const height = bandHeight(value);
    return value?.fond?.type === 'image' && height ? floatingImage(images.get(value.fond.asset), { x: 0, y: position === 'entete' ? 0 : geo.PH - height, width: geo.PW, height }, true) : [];
  });
  return [
    ...(cover?.type === 'image' ? floatingImage(images.get(cover.asset), { x: 0, y: 0, width: geo.PW, height: geo.PH }, true) : []),
    ...backgrounds,
    ...logos.slice(0, MAX_LOGOS).flatMap((logo) => {
      const width = Math.min(mmVersPt(bounded(logo?.largeur_mm, 1, 300, 30)), geo.PW);
      return floatingImage(images.get(logo?.asset), { x: Math.min(mmVersPt(bounded(logo?.x_mm, 0, 300, 0)), geo.PW - width), y: Math.min(mmVersPt(bounded(logo?.y_mm, 0, 400, 0)), geo.PH - 1), width });
    }),
  ];
}

const versionLine = (r: Report): string => {
  const v = r.d.versionExport;
  return v ? `Copie de travail de la version v${v.numero} · SHA-256 ${String(v.contentHash).slice(0, 16)}… · ${v.hashAlgo || 'sha256-c1'}` : 'Copie de travail';
};

function headerOf(r: Report, variant: Variant): Header {
  const stamp = renderer.distributionStampText(r.d);
  const floating = pictures(r, variant);
  const builtIn = r.custom || variant === 'garde' ? null : { zones: { gauche: 'HEIMDALL DFIR', centre: upper(r.d.classification, 'CONFIDENTIEL'), droite: r.d.caseData.case_number || '' }, hauteur_mm: 10, filet_pt: 0.6 };
  return new Header({
    children: [
      new Paragraph({ alignment: AlignmentType.CENTER, children: [...floating, new TextRun({ text: clean(stamp), bold: true, size: 16 })] }),
      ...bandParagraph(r, builtIn ?? band(r, variant, 'entete'), 'entete'),
    ],
  });
}

function footerOf(r: Report, variant: Variant): Footer {
  const builtIn = r.custom || variant === 'garde' ? null : { zones: { gauche: clean(r.d.footerText || r.d.org || 'Heimdall DFIR').replace(/[{}]/g, ''), droite: 'Page {{page}} / {{pages}}' }, hauteur_mm: 10, filet_pt: 0.6 };
  return new Footer({
    children: [
      ...bandParagraph(r, builtIn ?? band(r, variant, 'pied'), 'pied'),
      new Paragraph({ alignment: AlignmentType.CENTER, children: [new TextRun({ text: clean(versionLine(r)), size: 13, color: '5B6577' })] }),
    ],
  });
}

function cover(r: Report): Block[] {
  const { d, ctx } = r;
  const texts = object(pageOf(r, 'garde')?.garde) || {};
  const base: any = { ...contexteDeBase(d, r.content, 'brouillon'), diffusion: 'Copie de travail', page: '1', pages: '' };
  const filled = (value: unknown): string => (typeof value === 'string' && value.trim() ? remplirChamps(value, base) : '');
  const title = r.custom ? filled(texts.titre) || 'Rapport' : d.caseData.title || 'Investigation';
  const subtitle = r.custom ? filled(texts.sous_titre) || d.caseData.title : `Rapport d'analyse forensique numérique`;
  const badge = !r.custom && d.aiNarrative ? libellesNarratif(d.narrativeOrigine).badge : null;
  const info = infosGarde(d, 'brouillon').map(([label, value]) => [label, label === 'Diffusion' ? 'Copie de travail' : value]);
  const out: Block[] = [
    ...(r.custom ? [] : [line(ctx, d.org || 'Heimdall DFIR', { secondary: true })]),
    new Paragraph({ spacing: { before: 2400, after: 160 }, children: textRuns(title, { bold: true, size: 56 }) }),
    ...(subtitle ? [new Paragraph({ spacing: { after: 480 }, children: textRuns(subtitle, { size: 30, color: r.custom ? hex(r.content?.style?.accent, hex(r.accent)) : hex(r.accent) }) })] : []),
    new Paragraph({ spacing: { after: 480 }, children: [new TextRun({ text: WORKING_COPY, bold: true }), new TextRun({ text: WORKING_COPY_NOTICE })] }),
  ];
  if (badge) out.push(line(ctx, badge, { bold: true, size: 8 }));
  if (!r.custom || texts.bloc_affaire !== false) out.push(...dataTable(ctx, null, info, [130, 370], r.frame));
  return out;
}

function tables(r: Report): Block[] {
  const heading = (text: string) => new Paragraph({ keepNext: true, spacing: { before: 320, after: 160 }, children: [new TextRun({ text, bold: true, size: 30 })] });
  const captions = r.settings.liste_figures ? r.ctx.captions : [];
  return [
    ...(r.settings.table_matieres ? [heading('Table des matières'), new TableOfContents('Table des matières', { hyperlink: true, headingStyleRange: '1-3' })] : []),
    ...(captions.length ? [
      heading('Liste des figures et des tableaux'),
      ...captions.map((c) => new Paragraph({ children: [new InternalHyperlink({ anchor: c.anchor, children: textRuns(c.label) })] })),
    ] : []),
  ] as Block[];
}

function headingStyle(style: any, level: number) {
  const size = level === 0 ? Math.max(15, style.tailleTitres[1] + 1) : style.tailleTitres[level];
  const colour = style.couleursTitres?.[Math.max(1, level)];
  return {
    run: { font: fontFamily(style.polices.titres || style.polices.gras), size: halfPoints(size), bold: true, color: hex(colour, hex(style.couleurs.texte)) },
    paragraph: { keepNext: true, spacing: { before: twips(level === 0 ? 18 : 8), after: twips(6) } },
  };
}

const listLevels = (format: (typeof LevelFormat)[keyof typeof LevelFormat], text: (level: number) => string) =>
  Array.from({ length: LIST_LEVELS }, (_, level) => ({ level, format, text: text(level), alignment: AlignmentType.LEFT }));

/** Builds the editable copy of a report from data that is already filtered, pseudonymised and defanged. */
export async function renderWord(data: any, { images = new Map() }: { images?: Map<string, Buffer> } = {}): Promise<Buffer> {
  if (data.diffusion === 'finale') throw new Error('A Word export is a working copy, never a final report');
  const r = new Report(data, images);
  const { ctx, geo } = r;
  const { style } = ctx;

  const interim = renderer.extraBlocks(data, INTERIM_KEY);
  if (interim) {
    ctx.enterSection(null);
    r.title(data.sectionTitles?.[INTERIM_KEY] || UNTITLED_SECTION);
    r.written(INTERIM_KEY, interim);
  }
  const templateHasSummary = r.custom && sectionsDuModele(r.content).some((s) => s.cle === 'executive_summary');
  executive(r, templateHasSummary);
  let n = r.custom ? templateText(r, 2) : builtInText(r, 2);
  n = dataSections(r, n);
  if (!r.custom) {
    if (renderer.isRemovedSection(data, 'recommendations')) r.removed();
    const content = renderer.blocsDe(data, 'recommendations');
    if (content) {
      r.title('Recommandations', n++);
      r.written('recommendations', content);
      r.aiWarning();
    }
  }
  if ([...Object.values(data.blocs || {}), data.noteBlocs].some((b) => Array.isArray(b) && aNature(b))) r.note(LEGENDE_NATURE);
  const main = r.body;
  r.body = [];
  annexes(r, n);
  const last = r.body;
  r.body = last.length ? last : main;
  if (data.neutralisation) r.note(renderer.MENTION_NEUTRALISATION);
  r.note(renderer.removalTotalText(data), { secondary: false });

  const page = {
    size: { width: twips(geo.PW), height: twips(geo.PH) },
    margin: { top: twips(geo.TOP), bottom: twips(geo.PH - geo.BOTTOM), left: twips(geo.ML), right: twips(geo.MR), header: 360, footer: 360 },
  };
  const section = (variant: Variant, children: Block[]): ISectionOptions => ({
    properties: { page, type: SectionType.NEXT_PAGE },
    headers: { default: headerOf(r, variant) },
    footers: { default: footerOf(r, variant) },
    children,
  });
  const contents = tables(r);
  const sections = [section('garde', cover(r)), ...(contents.length ? [section('corps', contents)] : []), section('corps', main), ...(last.length ? [section('annexes', last)] : [])];

  const info = data.pdfInfo || {};
  const version = data.versionExport;
  const document = new Document({
    title: clean(info.Title || 'Rapport'),
    subject: clean(info.Subject || ''),
    creator: clean(info.Author || data.generatedBy || 'Heimdall DFIR'),
    lastModifiedBy: 'Heimdall DFIR',
    keywords: clean(info.Keywords || ''),
    description: `${WORKING_COPY}${WORKING_COPY_NOTICE}`,
    ...(version ? { customProperties: [
      { name: 'HeimdallVersion', value: String(version.numero) }, { name: 'HeimdallVersionId', value: String(version.id || '') },
      { name: 'HeimdallContentSha256', value: String(version.contentHash) }, { name: 'HeimdallHashAlgo', value: String(version.hashAlgo || 'sha256-c1') },
    ] } : {}),
    styles: {
      default: {
        document: { run: { font: fontFamily(style.polices.normal), size: halfPoints(style.taille), color: hex(style.couleurs.texte) } },
        heading1: headingStyle(style, 0), heading2: headingStyle(style, 1), heading3: headingStyle(style, 2), heading4: headingStyle(style, 3),
      },
    },
    numbering: {
      config: [
        { reference: BULLETS, levels: listLevels(LevelFormat.BULLET, () => '•') },
        { reference: ORDERED, levels: listLevels(LevelFormat.DECIMAL, (level) => `%${level + 1}.`) },
      ],
    },
    footnotes: ctx.footnotes,
    sections,
  });
  return Packer.toBuffer(document);
}
