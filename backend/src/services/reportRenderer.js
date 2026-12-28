'use strict';
const { libellesNarratif } = require('./reportNarrative');
const { integrityLabel, integritySummary, formatUtcDateTime } = require('./reportIntegrity');

// ─────────────────────────────────────────────────────────────────────────────
// Premium forensic report renderer (pdfkit vector engine).
//
// Produces a designed, IR-firm-grade PDF: branded cover, an executive dashboard
// page (threat gauge + KPIs + severity bars + ATT&CK strip), a MITRE heatmap,
// severity-chipped findings, IOC tables, an analyst timeline, and a chain of
// custody — with a running header/footer and page numbers on every page.
//
// All geometry is in PDF points (A4 = 595.28 × 841.89). The document MUST be
// created with `bufferPages: true` so the chrome pass can number every page.
// ─────────────────────────────────────────────────────────────────────────────

const PDFDocument = require('pdfkit');
const {
  INK, SUB, FAINT, HAIR, PANEL, PAPER, COVER, COVER2,
  F, FB, FI, FM, FMB, geoDe,
} = require('./reportPdfTheme');
const {
  rendreBlocs, STYLE_BLOCS, PAGES_MAX, aNature, LEGENDE_NATURE,
  ensure, configurerStructure, definirSection, repererDoc, dessinerNotes, indexPage, propre,
} = require('./reportRichRenderer');
const { nettoyerTexteUnicode } = require('./reportTexte');
const { sectionsDuModele } = require('./reportSectionsModele');
const { CLES_SECTIONS } = require('./reportDraftMigration');
const { EXTRA_KEYS: STORED_EXTRA_KEYS, INTERIM_KEY, UNTITLED_SECTION, orderSections } = require('./reportCustomSections');
const EXTRA_KEYS = STORED_EXTRA_KEYS.filter((cle) => cle !== INTERIM_KEY);
const { aDuContenu } = require('./reportRichText');
const { estPersonnalise, ouvrirRapport, fermerRapport, sectionsVides } = require('./reportRenduModele');
const { geometrie } = require('./reportGeometrie');
const { neutraliserModeleContenu } = require('./reportExportNeutralisation');
const { dessinerFiligrane, dessinerMarqueApercu } = require('./reportIdentite');
const { AUDIENCE_LABELS, tlpLabel } = require('./reportExportTarget');

const SEV = {
  CRITIQUE: '#D7263D', 'ÉLEVÉ': '#E8730C', MOYEN: '#C99A06', FAIBLE: '#2E9E5B',
  critical: '#D7263D', high: '#E8730C', medium: '#C99A06', low: '#2E9E5B', info: '#6B7280',
};
const sevColor = (k) => SEV[k] || SEV[String(k || '').toLowerCase()] || '#6B7280';

const fmtDate = (d) => { try { return new Date(d).toLocaleString('fr-FR', { dateStyle: 'medium', timeStyle: 'short' }); } catch { return '—'; } };
const fmtDay = (d) => { try { return new Date(d).toLocaleDateString('fr-FR', { dateStyle: 'long' }); } catch { return '—'; } };
const short = (s, n) => { s = String(s == null ? '' : s); return s.length > n ? s.slice(0, n - 1) + '…' : s; };

// ── Low-level helpers ────────────────────────────────────────────────────────

function chip(doc, x, y, text, color, { fill = true } = {}) {
  doc.font(FB).fontSize(7.5);
  const tw = doc.widthOfString(text);
  const w = tw + 12, h = 14;
  doc.save();
  if (fill) {
    doc.roundedRect(x, y, w, h, 3).fillColor(color).fillOpacity(0.12).fill();
    doc.fillOpacity(1).roundedRect(x, y, w, h, 3).lineWidth(0.7).strokeColor(color).strokeOpacity(0.45).stroke();
  }
  doc.strokeOpacity(1).fillColor(color).text(text, x + 6, y + 3.5, { lineBreak: false });
  doc.restore();
  return w;
}

// Headings chosen by the analyst can be long, so they wrap instead of running off the page.
function sectionTitle(doc, num, title, A, { wrap = false } = {}) {
  const { MX, CW } = geoDe(doc);
  let extra = 0;
  if (wrap) {
    doc.font(FB).fontSize(14);
    extra = Math.max(0, doc.heightOfString(title, { width: CW - 32 }) - doc.currentLineHeight());
  }
  ensure(doc, 46 + extra);
  definirSection(doc, num);
  repererDoc(doc, { type: 'section', numero: num, texte: String(title), y: doc.y });
  const y = doc.y;
  doc.save();
  doc.roundedRect(MX, y, 22, 22, 4).fillColor(A).fillOpacity(0.12).fill();
  doc.fillOpacity(1).fillColor(A).font(FB).fontSize(11).text(String(num), MX, y + 5.5, { width: 22, align: 'center' });
  doc.fillColor(INK).font(FB).fontSize(14).text(title, MX + 32, y + 3.5, { width: CW - 32, ...(wrap ? {} : { lineBreak: false }) });
  doc.restore();
  doc.y = y + 30 + extra;
  doc.save().moveTo(MX, doc.y).lineTo(MX + CW, doc.y).lineWidth(0.8).strokeColor(HAIR).stroke().restore();
  doc.y += 12;
}

function subLabel(doc, text, color) {
  const { MX } = geoDe(doc);
  ensure(doc, 18);
  doc.font(FB).fontSize(8.5).fillColor(color || SUB)
    .text(String(text).toUpperCase(), MX, doc.y, { characterSpacing: 0.6, lineBreak: false });
  doc.y += 14;
}

function para(doc, text, { color = SUB, size = 9.5, x, width, gap = 6 } = {}) {
  if (!text) return;
  const g = geoDe(doc);
  if (x === undefined) x = g.MX;
  if (width === undefined) width = g.CW;
  ensure(doc, 30);
  doc.font(F).fontSize(size).fillColor(color).text(String(text), x, doc.y, { width, align: 'justify', lineGap: 1.5 });
  doc.y += gap;
}

function legendeNature(doc, d) {
  const listes = [...Object.values(d.blocs || {}), d.noteBlocs];
  if (!listes.some((b) => Array.isArray(b) && aNature(b))) return;
  para(doc, LEGENDE_NATURE, { color: SUB, size: 8, gap: 8 });
}

const MENTION_NEUTRALISATION = 'Les adresses IP, domaines, URL et adresses e-mail de ce document sont neutralisés ([.], hxxp), sauf les domaines et plages de la liste de confiance de l’organisation et les exceptions signalées. Les valeurs exactes figurent dans la liste des IOC de l’affaire. Aucun lien de ce document ne pointe vers un indicateur.';

function mentionNeutralisation(doc, d) {
  if (!d.neutralisation) return;
  para(doc, MENTION_NEUTRALISATION, { color: SUB, size: 8, gap: 8 });
}

const MODELE_IA_SUR = /^[A-Za-z0-9._:-]{1,80}$/;

function aiWarningText(d) {
  const iaEnAttente = Boolean(d.iaNonValidee) && Object.values(d.iaNonValidee).some(Boolean);
  if (!iaEnAttente && (!d.aiNarrative || (d.narrativeOrigine && d.narrativeOrigine !== 'ia'))) return null;
  const modele = typeof d.narrativeModel === 'string' && MODELE_IA_SUR.test(d.narrativeModel) ? d.narrativeModel : null;
  return `Ce texte a été généré par une IA${modele ? ` (modèle : ${modele})` : ''}. Il peut contenir des erreurs ou des hallucinations et doit être vérifié par l’analyste avant toute utilisation.`;
}

function avertissementIa(doc, d) {
  const texte = aiWarningText(d);
  if (texte) para(doc, texte, { color: SUB, size: 8, gap: 8 });
}

const NOTE_IA = "Passage proposé par une IA, non validé par l'analyste.";

function blocsDe(d, cle) {
  const b = d.blocs && d.blocs[cle];
  return Array.isArray(b) && b.length ? b : null;
}

function blocEtiquette(doc, d, cle, label, blocs, A, { gap = 14, repere = false, wrap = false } = {}) {
  const { MX } = geoDe(doc);
  const nonValide = !!(d.iaNonValidee && d.iaNonValidee[cle]);
  ensure(doc, 40);
  if (repere) repererDoc(doc, { type: 'section', numero: null, texte: String(label), y: doc.y });
  if (label !== null) drawLabel(doc, label, A, wrap);
  const style = { ...(d.styleBlocs || STYLE_BLOCS), budget: d.budgetPages };
  if (nonValide) style.iaItalique = true;
  rendreBlocs(doc, blocs, style);
  if (nonValide) para(doc, NOTE_IA, { color: SUB, size: 8, gap: 6 });
  doc.y += gap;
}

function drawLabel(doc, label, A, wrap) {
  const { MX, CW } = geoDe(doc);
  const ly = doc.y;
  doc.save().rect(MX, ly + 1, 3, 9).fillColor(A).fill().restore();
  const options = wrap ? { characterSpacing: 0.5, width: CW - 9 } : { characterSpacing: 0.5, lineBreak: false };
  doc.font(FB).fontSize(8.5).fillColor(A).text(String(label).toUpperCase(), MX + 9, ly, options);
  doc.y = wrap ? Math.max(ly + 15, doc.y + 5) : ly + 15;
}

const isHiddenSection = (d, cle) => Boolean(d.distribution?.hiddenSections.includes(cle));

// Untitled sections are printed only for their content, so that no written text stays invisible.
function extraBlocks(d, cle) {
  const blocs = blocsDeCle(d, cle);
  if (!blocs || isHiddenSection(d, cle)) return null;
  if (d.sectionTitles?.[cle] || aDuContenu(blocs) || blocs.some((b) => b.type === 'removedPassage')) return blocs;
  return null;
}

function drawInterimChanges(doc, d, A) {
  const blocs = extraBlocks(d, INTERIM_KEY);
  if (!blocs) return;
  doc.addPage(); doc.y = geoDe(doc).TOP;
  definirSection(doc, null);
  blocEtiquette(doc, d, INTERIM_KEY, propre(d.sectionTitles?.[INTERIM_KEY] || UNTITLED_SECTION, d.styleBlocs), blocs, A, { repere: true, wrap: true });
}

function drawExtraSections(doc, d, num, A) {
  const present = [...CLES_SECTIONS, ...EXTRA_KEYS.filter((cle) => extraBlocks(d, cle))];
  let n = num;
  for (const cle of orderSections(d.sectionOrder, present).filter((k) => EXTRA_KEYS.includes(k))) {
    doc.addPage(); doc.y = geoDe(doc).TOP;
    sectionTitle(doc, n, propre(d.sectionTitles?.[cle] || UNTITLED_SECTION, d.styleBlocs), A, { wrap: true });
    blocEtiquette(doc, d, cle, null, extraBlocks(d, cle), A);
    avertissementIa(doc, d);
    n++;
  }
  return n;
}

// AI / highlight callout box.
function callout(doc, title, text, A) {
  const { MX, CW } = geoDe(doc);
  if (!text) return;
  doc.font(F).fontSize(9.5);
  const inset = 12;
  const h = doc.heightOfString(String(text), { width: CW - inset * 2 - 4, lineGap: 1.5 }) + 34;
  ensure(doc, h + 8);
  const y = doc.y;
  doc.save();
  doc.roundedRect(MX, y, CW, h, 7).fillColor(A).fillOpacity(0.05).fill();
  doc.fillOpacity(1).roundedRect(MX, y, CW, h, 7).lineWidth(0.8).strokeColor(A).strokeOpacity(0.3).stroke();
  doc.strokeOpacity(1).rect(MX, y + 6, 3, h - 12).fillColor(A).fill();
  doc.fillColor(A).font(FB).fontSize(8).text(String(title).toUpperCase(), MX + inset, y + 11, { characterSpacing: 0.6 });
  doc.fillColor(INK).font(F).fontSize(9.5).text(String(text), MX + inset, y + 24, { width: CW - inset * 2 - 4, lineGap: 1.5, align: 'justify' });
  doc.restore();
  doc.y = y + h + 10;
}

// ── Cover ────────────────────────────────────────────────────────────────────

function drawCover(doc, d, A) {
  const { PW, PH, MX, MR, CW } = geoDe(doc);
  doc.rect(0, 0, PW, PH).fill(COVER);
  doc.rect(0, 0, PW, 250).fill(COVER2);
  doc.rect(0, 0, PW, 4).fill(A);   // accent rule top

  // wordmark — `continued` keeps x tracking correct across the colour change + characterSpacing
  doc.font(FB).fontSize(13);
  doc.fillColor('#FFFFFF').text('HEIMDALL', MX, 56, { characterSpacing: 3, continued: true });
  doc.fillColor(A).text(' DFIR', { characterSpacing: 3 });
  doc.fillColor(FAINT).font(FM).fontSize(8).text((d.org || 'Heimdall DFIR'), PW - MR - 240, 60, { width: 240, align: 'right', lineBreak: false });

  // classification banner
  const cls = (d.classification || 'CONFIDENTIEL').toUpperCase();
  doc.font(FB).fontSize(8);
  const cw = doc.widthOfString(cls) + 18;
  doc.roundedRect(MX, 300, cw, 18, 3).fillColor(SEV.CRITIQUE).fillOpacity(0.18).fill();
  doc.fillOpacity(1).fillColor('#FF8A95').font(FB).fontSize(8).text(cls, MX + 9, 304.5, { lineBreak: false });

  // title — measured so everything below it is placed without collisions
  const TY = 332;
  const title = short(d.caseData.title || 'Investigation', 84);
  doc.font(FB).fontSize(27);
  const titleH = doc.heightOfString(title, { width: CW, lineGap: 2 });
  doc.fillColor('#FFFFFF').text(title, MX, TY, { width: CW, lineGap: 2 });
  let y = TY + titleH + 10;
  doc.fillColor(A).font(FMB).fontSize(13).text(d.caseData.case_number || '', MX, y, { lineBreak: false });
  y += 20;
  doc.fillColor(FAINT).font(F).fontSize(11).text(`Rapport d'analyse forensique numérique${d.interimNumber ? ` · Rapport d'étape ${d.interimNumber}` : ''}`, MX, y, { lineBreak: false });
  y += 28;

  // severity ribbon
  const pr = d.caseData.priority || 'MOYEN';
  const prC = sevColor(pr);
  doc.roundedRect(MX, y, 150, 42, 6).fillColor(prC).fillOpacity(0.16).fill();
  doc.fillOpacity(1).fillColor(prC).font(FB).fontSize(8).text('PRIORITÉ', MX + 12, y + 9, { characterSpacing: 0.8, lineBreak: false });
  doc.fillColor('#FFFFFF').font(FB).fontSize(15).text(String(pr).toUpperCase(), MX + 12, y + 21, { lineBreak: false });

  // metadata grid (fixed lower band so it never collides with a tall title)
  const meta = [
    ['Investigateur', d.caseData.investigator_name || 'Non assigné'],
    ['Statut', String(d.caseData.status || '—').toUpperCase()],
    ['Ouvert le', fmtDay(d.caseData.opened_at || d.caseData.created_at)],
    ['Preuves analysées', String((d.evidence || []).length)],
    ['Indicateurs (IOC)', String((d.iocs || []).length)],
    ['Techniques ATT&CK', String((d.mitre || []).length)],
  ];
  const my = 632;
  for (let i = 0; i < meta.length; i++) {
    const col = i % 2, row = Math.floor(i / 2);
    const x = MX + col * (CW / 2), yy = my + row * 50;
    doc.fillColor(FAINT).font(FM).fontSize(7.5).text(meta[i][0].toUpperCase(), x, yy, { characterSpacing: 0.5, lineBreak: false });
    doc.fillColor('#FFFFFF').font(FB).fontSize(12).text(short(meta[i][1], 38), x, yy + 12, { width: CW / 2 - 20, lineBreak: false });
  }

  // bottom bar
  doc.rect(0, PH - 60, PW, 60).fill(COVER2);
  doc.rect(0, PH - 60, PW, 2).fill(A);
  const reportId = `HD-${(d.caseData.case_number || 'CASE').replace(/[^A-Za-z0-9]/g, '')}-${new Date().toISOString().slice(0, 10).replace(/-/g, '')}`;
  doc.fillColor(FAINT).font(FM).fontSize(8).text(`RAPPORT ${reportId}`, MX, PH - 42, { lineBreak: false });
  doc.fillColor(FAINT).font(FM).fontSize(8).text(`${fmtDate(new Date())}  ·  ${d.generatedBy || ''}`, PW - MR - 280, PH - 42, { width: 280, align: 'right', lineBreak: false });
  if (d.versionExport) {
    doc.fillColor(FAINT).font(FM).fontSize(7).text(`SHA-256 ${d.versionExport.contentHash}`, MX, PH - 74, { width: CW, lineBreak: false });
    doc.fillColor(FAINT).font(FM).fontSize(7).text(`Version ${d.versionExport.id || ''} · ${d.versionExport.hashAlgo || 'sha256-c1'}`, MX, PH - 86, { width: CW, lineBreak: false });
  }
  const badge = d.aiNarrative ? libellesNarratif(d.narrativeOrigine).badge : null;
  if (badge) {
    doc.rect(MX, PH - 24, 5, 5).fill(A);
    doc.fillColor(A).font(FB).fontSize(7).text(badge, MX + 9, PH - 26, { characterSpacing: 0.6, lineBreak: false });
  }
}

// ── Executive dashboard ──────────────────────────────────────────────────────

function drawGauge(doc, cx, cy, r, pct, color) {
  const a0 = Math.PI * 0.75, a1 = Math.PI * 2.25, span = a1 - a0;
  const steps = 64;
  const pt = (a) => [cx + Math.cos(a) * r, cy + Math.sin(a) * r];
  doc.save().lineWidth(9).lineCap('round');
  // track
  doc.strokeColor(HAIR);
  for (let i = 0; i < steps; i++) {
    const [x1, y1] = pt(a0 + span * (i / steps)), [x2, y2] = pt(a0 + span * ((i + 1) / steps));
    doc.moveTo(x1, y1).lineTo(x2, y2).stroke();
  }
  // value
  const vs = Math.max(0, Math.round(steps * (pct / 100)));
  doc.strokeColor(color);
  for (let i = 0; i < vs; i++) {
    const [x1, y1] = pt(a0 + span * (i / steps)), [x2, y2] = pt(a0 + span * ((i + 1) / steps));
    doc.moveTo(x1, y1).lineTo(x2, y2).stroke();
  }
  doc.restore();
  doc.fillColor(INK).font(FB).fontSize(26).text(String(Math.round(pct)), cx - 40, cy - 16, { width: 80, align: 'center', lineBreak: false });
  doc.fillColor(FAINT).font(FM).fontSize(7.5).text('/ 100', cx - 40, cy + 13, { width: 80, align: 'center', lineBreak: false });
}

function kpiTile(doc, x, y, w, label, value, color) {
  const h = 56;
  doc.save();
  doc.roundedRect(x, y, w, h, 6).fillColor(PANEL).fill();
  doc.roundedRect(x, y, w, h, 6).lineWidth(0.8).strokeColor(HAIR).stroke();
  doc.rect(x, y + 8, 3, h - 16).fillColor(color || INK).fill();
  const title = String(label).toUpperCase();
  doc.fillColor(FAINT).font(FM).fontSize(7);
  const narrow = doc.widthOfString(title, { characterSpacing: 0.4 }) > w - 18;
  if (narrow) doc.text(title, x + 12, y + 7, { width: w - 16 });
  else doc.text(title, x + 12, y + 10, { width: w - 18, characterSpacing: 0.4, lineBreak: false });
  doc.fillColor(color || INK).font(FB).fontSize(narrow ? 18 : 22).text(String(value), x + 12, y + (narrow ? 30 : 22), { width: w - 18, lineBreak: false });
  doc.restore();
}

function severityBars(doc, x, y, w, counts) {
  const order = ['CRITIQUE', 'ÉLEVÉ', 'MOYEN', 'FAIBLE'];
  const max = Math.max(1, ...order.map(k => counts[k] || 0));
  let yy = y;
  for (const k of order) {
    const n = counts[k] || 0, c = sevColor(k);
    doc.fillColor(SUB).font(F).fontSize(8.5).text(k, x, yy + 1, { width: 60, lineBreak: false });
    const bx = x + 66, bw = w - 66 - 28;
    doc.roundedRect(bx, yy, bw, 9, 2).fillColor(HAIR).fill();
    const fw = Math.max(n > 0 ? 5 : 0, bw * (n / max));
    if (fw > 0) doc.roundedRect(bx, yy, fw, 9, 2).fillColor(c).fill();
    doc.fillColor(INK).font(FB).fontSize(9).text(String(n), bx + bw + 6, yy, { width: 22, align: 'right', lineBreak: false });
    yy += 18;
  }
  return yy;
}

function idsSuggestions(noeud, ids, profondeur) {
  if (profondeur > 12 || noeud === null || typeof noeud !== 'object') return;
  if (Array.isArray(noeud)) {
    for (const e of noeud) idsSuggestions(e, ids, profondeur + 1);
    return;
  }
  if ((noeud.suggestion === 'ajout' || noeud.suggestion === 'retrait') && typeof noeud.text === 'string') {
    ids.add(typeof noeud.suggestionId === 'string' ? noeud.suggestionId : `sans-id-${ids.size}`);
  }
  for (const v of Object.values(noeud)) if (v !== null && typeof v === 'object') idsSuggestions(v, ids, profondeur + 1);
}

function compterSuggestionsRendues(d) {
  const ids = new Set();
  idsSuggestions(d.blocs, ids, 0);
  idsSuggestions(d.noteBlocs, ids, 0);
  return ids.size;
}

function ligneSuggestions(doc, d) {
  if (d.diffusion === 'finale') return;
  const n = Number.isInteger(d.suggestionsEnAttente) ? d.suggestionsEnAttente : compterSuggestionsRendues(d);
  if (n === 0) return;
  para(doc, `Contient ${n} suggestion${n > 1 ? 's' : ''} en attente`, { color: SUB, size: 8.5, gap: 8 });
}

const isRemovedSection = (d, key) => Boolean(d.distribution?.removedSections.includes(key));

function removedSectionLine(doc) {
  para(doc, 'Section non communiquée', { color: SUB, size: 9, gap: 14 });
}

function distributionNotices(d) {
  const dist = d.distribution;
  const audience = dist?.audience ? `Version destinée au public ${AUDIENCE_LABELS[dist.audience]}. ` : '';
  return [
    ...(d.pseudonymized ? [{ text: 'Les noms de personnes recensés sont remplacés par des pseudonymes (« Utilisateur A »).' }] : []),
    ...(dist?.removalNotice ? [{ text: `${audience}Des passages peuvent avoir été retirés.` }] : []),
    ...(dist?.targeted ? [{ text: 'Les compteurs et le tableau de bord portent sur le dossier entier.', secondary: true }] : []),
  ];
}

function distributionNotice(doc, d) {
  for (const { text, secondary } of distributionNotices(d)) para(doc, text, { color: secondary ? SUB : INK, size: secondary ? 8 : 8.5, gap: 8 });
}

function removalTotalText(d) {
  const passages = d.distribution?.removedPassages ?? 0;
  const sections = d.distribution?.removedSections.length ?? 0;
  if (passages + sections === 0) return null;
  const count = (n, one, many) => `${n} ${n > 1 ? many : one}`;
  const parts = [
    ...(passages ? [count(passages, 'passage non communiqué', 'passages non communiqués')] : []),
    ...(sections ? [count(sections, 'section non communiquée', 'sections non communiquées')] : []),
  ];
  return `Retraits : ${parts.join(' et ')}.`;
}

function removalTotal(doc, d) {
  const text = removalTotalText(d);
  if (text) para(doc, text, { color: INK, size: 9, gap: 8 });
}

function distributionStampText(d) {
  const dist = d.distribution;
  if (!dist) return '';
  return [
    ...(dist.audience ? [`Public : ${AUDIENCE_LABELS[dist.audience]}`] : []),
    ...(dist.tlp ? [`TLP:${tlpLabel(dist.tlp)}`] : []),
  ].join('  ·  ');
}

// Stamped over every page, cover included, so that no template layout can leave the marking out.
function distributionStamp(doc, d) {
  const text = distributionStampText(d);
  if (!text) return;
  const { PW } = geoDe(doc);
  const range = doc.bufferedPageRange();
  for (let i = range.start; i < range.start + range.count; i++) {
    doc.switchToPage(i);
    doc.save().font(FB).fontSize(8);
    const width = doc.widthOfString(text) + 12;
    doc.rect((PW - width) / 2, 6, width, 13).fillColor('#FFFFFF').fill();
    doc.fillColor(INK).text(text, (PW - width) / 2 + 6, 9, { lineBreak: false });
    doc.restore();
  }
}

function executiveFigures(d) {
  // aggregate counts
  const counts = { CRITIQUE: 0, 'ÉLEVÉ': 0, MOYEN: 0, FAIBLE: 0 };
  for (const h of (d.hayabusa || [])) { if (h.level === 'critical') counts.CRITIQUE++; else if (h.level === 'high') counts['ÉLEVÉ']++; }
  for (const sgm of (d.sigma || [])) { const sv = String(sgm.severity || '').toLowerCase(); if (sv === 'critical') counts.CRITIQUE++; else if (sv === 'high') counts['ÉLEVÉ']++; else if (sv === 'medium') counts.MOYEN++; else counts.FAIBLE++; }
  for (const i of (d.iocs || [])) { if (!i.is_malicious) continue; const s = Number(i.severity) || 0; if (s >= 9) counts.CRITIQUE++; else if (s >= 7) counts['ÉLEVÉ']++; else if (s >= 4) counts.MOYEN++; else counts.FAIBLE++; }

  const malIocs = (d.iocs || []).filter(i => i.is_malicious).length;
  const totalFindings = Object.values(counts).reduce((a, b) => a + b, 0);

  // threat score: priority base + findings weight
  const prBase = { CRITIQUE: 80, 'ÉLEVÉ': 60, MOYEN: 38, FAIBLE: 18 }[d.caseData.priority] ?? 40;
  let score = prBase + counts.CRITIQUE * 6 + counts['ÉLEVÉ'] * 3 + counts.MOYEN * 1;
  score = Math.max(0, Math.min(100, score));
  const level = score >= 75 ? 'ÉLEVÉ' : score >= 45 ? 'MODÉRÉ' : 'FAIBLE';
  const tactics = [...new Set((d.mitre || []).map(m => m.tactic).filter(Boolean))];
  return { counts, malIocs, totalFindings, score, level, tactics };
}

function drawExecutive(doc, d, A) {
  const { MX, CW, TOP } = geoDe(doc);
  doc.addPage(); doc.y = TOP;
  ligneSuggestions(doc, d);
  sectionTitle(doc, 1, 'Synthèse exécutive', A);
  distributionNotice(doc, d);

  const { counts, malIocs, totalFindings, score, level, tactics } = executiveFigures(d);
  const levelC = score >= 75 ? SEV.CRITIQUE : score >= 45 ? SEV.MOYEN : SEV.FAIBLE;

  // top band: gauge (left) + KPIs (right)
  const bandY = doc.y;
  doc.save();
  doc.roundedRect(MX, bandY, 168, 150, 7).fillColor(PANEL).fill().lineWidth(0.8).strokeColor(HAIR).stroke();
  doc.restore();
  drawGauge(doc, MX + 84, bandY + 70, 48, score, levelC);
  doc.fillColor(FAINT).font(FM).fontSize(7.5).text('NIVEAU DE MENACE', MX, bandY + 122, { width: 168, align: 'center', characterSpacing: 0.5 });
  doc.fillColor(levelC).font(FB).fontSize(11).text(level, MX, bandY + 132, { width: 168, align: 'center', lineBreak: false });

  // KPI tiles 2×2 to the right
  const kx = MX + 184, kw = (CW - 184 - 12) / 2;
  kpiTile(doc, kx, bandY, kw, 'Preuves analysées', (d.evidence || []).length, INK);
  kpiTile(doc, kx + kw + 12, bandY, kw, 'IOC malveillants', malIocs, malIocs > 0 ? SEV.CRITIQUE : INK);
  kpiTile(doc, kx, bandY + 68, kw, 'Techniques ATT&CK', (d.mitre || []).length, A);
  kpiTile(doc, kx + kw + 12, bandY + 68, kw, 'Détections', totalFindings, totalFindings > 0 ? SEV['ÉLEVÉ'] : INK);
  doc.y = bandY + 150 + 18;

  // severity distribution
  subLabel(doc, 'Distribution par sévérité', SUB);
  ensure(doc, 80);
  doc.y = severityBars(doc, MX, doc.y, CW, counts) + 8;

  // ATT&CK tactic coverage strip
  if (tactics.length) {
    subLabel(doc, `Couverture ATT&CK · ${tactics.length} tactique(s)`, SUB);
    ensure(doc, 24);
    let cx = MX, cy = doc.y;
    for (const tac of tactics) {
      doc.font(FB).fontSize(7.5);
      const w = doc.widthOfString(tac) + 12;
      if (cx + w > MX + CW) { cx = MX; cy += 20; }
      chip(doc, cx, cy, tac, A);
      cx += w + 6;
    }
    doc.y = cy + 26;
  }

  // AI executive summary (the rest of the AI narrative lives in the dedicated "Analyse IA" section)
  if (d.blocs) {
    if (blocsDe(d, 'executive_summary')) {
      blocEtiquette(doc, d, 'executive_summary', libellesNarratif(d.narrativeOrigine).synthese, d.blocs.executive_summary, A);
      avertissementIa(doc, d);
    }
  } else if (d.aiNarrative?.executive_summary) {
    callout(doc, libellesNarratif(d.narrativeOrigine).synthese, d.aiNarrative.executive_summary, A);
    avertissementIa(doc, d);
  }
  if (isRemovedSection(d, 'executive_summary')) removedSectionLine(doc);
}

// ── Generic styled table ─────────────────────────────────────────────────────

const MIN_COLUMN_WIDTH = 44;

function fitColumns(cols, available) {
  const fitted = cols.map((c) => ({ ...c, w: Math.max(c.min || MIN_COLUMN_WIDTH / 2, c.w) }));
  let excess = fitted.reduce((sum, c) => sum + c.w, 0) - available;
  for (const col of [...fitted].sort((a, b) => b.w - a.w)) {
    if (excess <= 0) break;
    const cut = Math.min(excess, col.w - (col.min || MIN_COLUMN_WIDTH));
    if (cut <= 0) continue;
    col.w -= cut;
    excess -= cut;
  }
  return fitted;
}

const WRAPPED_LINE_HEIGHT = 10;
// The database allows 500 characters; defanging only adds a few brackets.
const IOC_VALUE_MAX = 1000;

function splitToWidth(doc, value, col) {
  doc.font(col.mono ? FM : F).fontSize(col.size || 8.5);
  const lines = [];
  let line = '';
  for (const char of String(value)) {
    if (line && doc.widthOfString(line + char) > col.w - 10) {
      lines.push(line);
      line = '';
    }
    line += char;
  }
  return [...lines, line];
}

function shrinkToFit(doc, text, size, available) {
  const width = doc.fontSize(size).widthOfString(text);
  return width > available ? (size * available) / width : size;
}

function clip(doc, text, available) {
  let end = text.length;
  while (end > 1 && doc.widthOfString(end < text.length ? `${text.slice(0, end)}…` : text) > available) end -= 1;
  return end < text.length ? `${text.slice(0, end)}…` : text;
}

function table(doc, columns, rows, { rowH = 18, headerColor } = {}) {
  const { MX, CW } = geoDe(doc);
  const cols = fitColumns(columns, CW);
  const total = cols.reduce((a, c) => a + c.w, 0);
  // header
  ensure(doc, rowH + 4);
  let y = doc.y;
  doc.save();
  doc.rect(MX, y, total, rowH).fillColor(headerColor || INK).fillOpacity(0.04).fill();
  doc.fillOpacity(1);
  let x = MX;
  for (const c of cols) {
    doc.fillColor(SUB).font(FB).fontSize(7.5).text(c.label.toUpperCase(), x + 6, y + 5.5, { width: c.w - 10, align: c.align || 'left', characterSpacing: 0.4, lineBreak: false });
    x += c.w;
  }
  doc.restore();
  doc.y = y + rowH;
  // rows
  const headerHeight = rowH;
  rows.forEach((r, i) => {
    const wrapped = new Map(cols.filter((c) => c.wrap && typeof r[c.key] !== 'function').map((c) => [c.key, splitToWidth(doc, short(r[c.key], c.max || 80), c)]));
    const lines = Math.max(1, ...[...wrapped.values()].map((l) => l.length));
    const rowH = headerHeight + (lines - 1) * WRAPPED_LINE_HEIGHT;
    ensure(doc, rowH);
    y = doc.y;
    if (i % 2 === 0) { doc.save().rect(MX, y, total, rowH).fillColor(PANEL).fillOpacity(0.6).fill().restore(); }
    x = MX;
    for (const c of cols) {
      const cell = r[c.key];
      if (typeof cell === 'function') { cell(doc, x, y, c.w, rowH); }
      else if (wrapped.has(c.key) && wrapped.get(c.key).length > 1) {
        doc.fillColor(c.color || INK).font(c.mono ? FM : F).fontSize(c.size || 8.5);
        wrapped.get(c.key).forEach((line, n) => doc.text(line, x + 6, y + 5.5 + n * WRAPPED_LINE_HEIGHT, { lineBreak: false }));
      }
      else {
        const fs = c.size || 8.5;
        doc.fillColor(c.color || INK).font(c.mono ? FM : F).fontSize(fs)
          .text(short(cell, c.max || 80), x + 6, y + 5.5, { width: c.w - 10, align: c.align || 'left', lineBreak: false, ellipsis: true, height: fs + 4 });
      }
      x += c.w;
    }
    doc.save().moveTo(MX, y + rowH).lineTo(MX + total, y + rowH).lineWidth(0.5).strokeColor(HAIR).stroke().restore();
    doc.y = y + rowH;
  });
  doc.y += 8;
}

// ── MITRE ────────────────────────────────────────────────────────────────────

function drawMitre(doc, d, num, A) {
  const { MX, CW, TOP, BOTTOM } = geoDe(doc);
  const rows = d.mitre || [];
  if (!rows.length) return false;
  doc.addPage(); doc.y = TOP;
  sectionTitle(doc, num, 'Techniques MITRE ATT&CK', A);

  // group by tactic
  const byTac = {};
  for (const r of rows) { (byTac[r.tactic || 'Autre'] ||= []).push(r); }
  const tileW = (CW - 12) / 3, tileH = 30;
  for (const [tac, techs] of Object.entries(byTac)) {
    ensure(doc, 18 + tileH + 8);   // keep the tactic label with at least its first row of tiles
    subLabel(doc, tac, A);
    let rowY = doc.y;
    techs.forEach((tch, i) => {
      const col = i % 3;
      if (col === 0) {
        if (rowY + tileH > BOTTOM) { doc.addPage(); doc.y = TOP; rowY = TOP; }
      }
      const x = MX + col * (tileW + 6);
      doc.save();
      doc.roundedRect(x, rowY, tileW, tileH, 4).fillColor(A).fillOpacity(0.06).fill();
      doc.fillOpacity(1).roundedRect(x, rowY, tileW, tileH, 4).lineWidth(0.7).strokeColor(A).strokeOpacity(0.3).stroke();
      doc.strokeOpacity(1).fillColor(A).font(FMB).fontSize(8).text(tch.technique_id || '—', x + 8, rowY + 6, { lineBreak: false });
      doc.fillColor(SUB).font(F).fontSize(7).text(short(tch.technique_name || tch.technique || '', 34), x + 8, rowY + 17, { width: tileW - 14, lineBreak: false });
      doc.restore();
      if (col === 2 || i === techs.length - 1) rowY += tileH + 6;
    });
    doc.y = rowY + 8;
  }
  return true;
}

// ── Findings (Hayabusa + Sigma + YARA) ───────────────────────────────────────

function drawFindings(doc, d, num, A) {
  const { MX, CW, TOP } = geoDe(doc);
  const hay = d.hayabusa || [], sigma = d.sigma || [], yara = d.yara || [];
  if (!hay.length && !sigma.length && !yara.length) return false;
  doc.addPage(); doc.y = TOP;
  sectionTitle(doc, num, 'Détections & alertes', A);

  if (hay.length) {
    subLabel(doc, `Hayabusa · Sigma EVTX (${hay.length})`, SEV.CRITIQUE);
    for (const h of hay) {
      ensure(doc, 30);
      const c = sevColor(h.level);
      const y = doc.y;
      doc.save().rect(MX, y + 2, 3, 22).fillColor(c).fill().restore();
      chip(doc, MX + 10, y, String(h.level || '').toUpperCase(), c);
      doc.fillColor(INK).font(FB).fontSize(9).text(short(h.rule_title || h.description || 'Détection', 70), MX + 10 + 56, y + 1, { width: CW - 66, lineBreak: false });
      doc.fillColor(FAINT).font(FM).fontSize(7.5).text(`${h.timestamp ? fmtDate(h.timestamp) : ''}${h.host_name ? '  ·  ' + h.host_name : ''}${h.tactics ? '  ·  ' + short(h.tactics, 40) : ''}`, MX + 10 + 56, y + 14, { width: CW - 66, lineBreak: false });
      doc.y = y + 28;
    }
    doc.y += 6;
  }

  if (sigma.length) {
    subLabel(doc, `Sigma Threat Hunting (${sigma.length})`, A);
    table(doc, [
      { key: 'rule', label: 'Règle', w: 240, mono: false, max: 52 },
      { key: 'sev', label: 'Sévérité', w: 90 },
      { key: 'n', label: 'Matches', w: CW - 240 - 90, min: 60, align: 'right', mono: true },
    ], sigma.map(s => ({
      rule: s.rule_name,
      sev: (doc, x, y, w) => { chip(doc, x + 6, y + 3, String(s.severity || 'info').toUpperCase(), sevColor(s.severity)); },
      n: String(s.match_count || 0),
    })));
  }

  if (yara.length) {
    subLabel(doc, `Correspondances YARA (${yara.length})`, SEV['ÉLEVÉ']);
    table(doc, [
      { key: 'rule', label: 'Règle', w: 230, max: 50 },
      { key: 'ev', label: 'Preuve', w: 180, color: SUB, max: 38 },
      { key: 'n', label: 'Chaînes', w: CW - 230 - 180, min: 60, align: 'right', mono: true },
    ], yara.slice(0, 60).map(y => ({ rule: y.rule_name, ev: y.evidence_name || '—', n: String(y.match_count || 0) })));
  }
  return true;
}

// ── IOCs ─────────────────────────────────────────────────────────────────────

function drawIocs(doc, d, num, A) {
  const { CW, TOP } = geoDe(doc);
  const iocs = d.iocs || [];
  if (!iocs.length) return false;
  doc.addPage(); doc.y = TOP;
  sectionTitle(doc, num, 'Indicateurs de compromission', A);

  table(doc, [
    { key: 'type', label: 'Type', w: 70, mono: true, color: A, size: 8 },
    { key: 'value', label: 'Valeur', w: 325, mono: true, size: 8, max: IOC_VALUE_MAX, wrap: true },
    { key: 'verdict', label: 'Verdict', w: CW - 70 - 325, min: 80 },
  ], iocs.map(i => ({
    type: String(i.ioc_type || i.type || '—').toUpperCase(),
    value: i.value,
    verdict: (doc, x, y, w) => {
      const mal = i.is_malicious;
      chip(doc, x + 6, y + 3, mal ? 'MALVEILLANT' : 'SUSPECT', mal ? SEV.CRITIQUE : SEV.MOYEN);
    },
  })), { rowH: 19 });
  return true;
}

// ── Analyst timeline ─────────────────────────────────────────────────────────

function analystTimeline(d, A) {
  const bm = d.bookmarks || [], pins = d.pins || [], notes = d.notes || [];
  return [
    ...bm.map(b => ({ t: b.event_time, title: b.title, desc: b.description, tac: b.mitre_tactic, tech: b.mitre_technique, who: b.author, kind: 'Bookmark', c: b.color || A })),
    ...pins.map(p => ({ t: p.event_time, title: p.title, desc: p.description, tac: null, tech: p.source, who: p.author, kind: 'Épingle', c: SEV['ÉLEVÉ'] })),
    ...notes.map(n => ({ t: n.created_at, title: n.note, desc: null, tac: null, tech: null, who: n.author, kind: 'Note', c: SEV.MOYEN })),
  ].sort((a, b) => new Date(a.t || 0) - new Date(b.t || 0));
}

function drawTimeline(doc, d, num, A) {
  const { MX, CW, TOP } = geoDe(doc);
  const bm = d.bookmarks || [], pins = d.pins || [], notes = d.notes || [];
  const total = bm.length + pins.length + notes.length;
  doc.addPage(); doc.y = TOP;
  sectionTitle(doc, num, `Chronologie de l'analyste (${total})`, A);

  if (total === 0) { para(doc, "Aucun événement repéré (bookmark, épingle ou note) pour ce cas.", { color: FAINT }); return true; }

  const items = analystTimeline(d, A);

  const railX = MX + 4, tx = railX + 14;
  for (const it of items) {
    const hasDesc = !!it.desc, hasWho = !!it.who;
    const ih = 26 + (hasDesc ? 12 : 0) + (hasWho ? 10 : 0);
    ensure(doc, ih);
    const y = doc.y;
    doc.save();
    doc.moveTo(railX, y + 2).lineTo(railX, y + ih - 2).lineWidth(1).strokeColor(HAIR).stroke();
    doc.circle(railX, y + 6, 3.2).fillColor(it.c).fill();
    doc.restore();
    doc.fillColor(FAINT).font(FM).fontSize(7.5).text(it.t ? fmtDate(it.t) : '—', tx, y + 1, { width: 130, lineBreak: false });
    chip(doc, tx + 136, y - 1, it.kind.toUpperCase(), it.c);
    if (it.tech) doc.fillColor(A).font(FMB).fontSize(7.5).text(short(it.tech, 16), tx + 202, y + 1, { lineBreak: false });
    doc.fillColor(INK).font(FB).fontSize(9).text(short(it.title || '', 92), tx, y + 14, { width: CW - 20, lineBreak: false });
    let yy = y + 26;
    if (hasDesc) { doc.fillColor(SUB).font(F).fontSize(8).text(short(it.desc, 112), tx, yy, { width: CW - 20, lineBreak: false }); yy += 12; }
    if (hasWho) { doc.fillColor(FAINT).font(FI).fontSize(7).text(`— ${it.who}`, tx, yy, { lineBreak: false }); }
    doc.y = y + ih;
  }
  return true;
}

// ── Evidence + chain of custody ──────────────────────────────────────────────

function drawEvidence(doc, d, num, A) {
  const { MX, CW, TOP } = geoDe(doc);
  const ev = d.evidence || [];
  doc.addPage(); doc.y = TOP;
  sectionTitle(doc, num, 'Preuves & chaîne de custody', A);
  const labels = ev.map(e => e.integrity || integrityLabel(e, null));
  para(doc, `${ev.length} preuve(s) collectée(s), dont ${ev.filter(e => e.is_highlighted).length} mise(s) en évidence. ${integritySummary(labels)}`, { color: SUB });
  doc.y += 4;

  const TONE_COLOR = { ok: SEV.FAIBLE, alert: SEV.CRITIQUE, warn: SEV['ÉLEVÉ'], neutral: FAINT };

  for (let i = 0; i < ev.length; i++) {
    const e = ev[i];
    const lab = labels[i];
    ensure(doc, 64);
    const y = doc.y;
    doc.save();
    doc.roundedRect(MX, y, CW, 58, 6).fillColor(PANEL).fill().lineWidth(0.8).strokeColor(HAIR).stroke();
    if (e.is_highlighted) doc.rect(MX, y + 6, 3, 46).fillColor(SEV['ÉLEVÉ']).fill();
    doc.fillColor(INK).font(FB).fontSize(10).text(short(e.name, 56), MX + 14, y + 9, { width: CW - 180, lineBreak: false });
    chip(doc, MX + CW - 150, y + 9, String(e.evidence_type || '—').toUpperCase(), A);
    if (e.is_highlighted) chip(doc, MX + CW - 66, y + 9, 'CLÉ', SEV['ÉLEVÉ']);
    const hsh = (lbl, v) => `${lbl} ${v || '—'}`;
    doc.fillColor(SUB).font(FM).fontSize(6.8);
    doc.text(hsh('SHA256', e.hash_sha256), MX + 14, y + 27, { width: CW - 28, lineBreak: false });
    const shortHashes = `${hsh('MD5', e.hash_md5)}     ${hsh('SHA1', e.hash_sha1)}`;
    doc.fontSize(shrinkToFit(doc, shortHashes, 6.8, CW - 28)).text(shortHashes, MX + 14, y + 37, { lineBreak: false });
    doc.fontSize(6.8);
    const added = `Ajouté ${formatUtcDateTime(e.created_at)}   ·   `;
    const room = Math.max(8, Math.floor((CW - 28 - doc.widthOfString(added)) / doc.widthOfString('M')));
    doc.fillColor(FAINT).font(FM).fontSize(6.8).text(added, MX + 14, y + 47, { continued: true });
    doc.fillColor(TONE_COLOR[lab.tone] || FAINT).text(short(lab.text, room), { lineBreak: false });
    doc.restore();
    doc.y = y + 64;
  }
  return true;
}

// ── Consolidated AI analysis (ties every AI-generated part together) ─────────

function drawAiAnalysis(doc, d, num, A) {
  const { MX, TOP } = geoDe(doc);
  const ai = d.aiNarrative;
  if (d.blocs) {
    const blocParts = [
      ['Découvertes principales', 'key_findings'],
      ['Analyse des indicateurs (IOC)', 'ioc_analysis'],
      ["Techniques & chaîne d'attaque (ATT&CK)", 'mitre_analysis'],
      ['Déroulé chronologique', 'timeline_narrative'],
    ].filter(([, cle]) => blocsDe(d, cle) || isRemovedSection(d, cle));
    if (!blocParts.length) return false;
    doc.addPage(); doc.y = TOP;
    const lib = libellesNarratif(d.narrativeOrigine);
    sectionTitle(doc, num, lib.titre, A);
    para(doc, lib.intro, { color: FAINT, size: 8.5 });
    avertissementIa(doc, d);
    doc.y += 6;
    for (const [label, cle] of blocParts) {
      if (isRemovedSection(d, cle)) removedSectionLine(doc);
      else blocEtiquette(doc, d, cle, label, d.blocs[cle], A);
    }
    return true;
  }
  if (!ai) return false;
  const parts = [
    ['Découvertes principales', ai.key_findings],
    ['Analyse des indicateurs (IOC)', ai.ioc_analysis],
    ["Techniques & chaîne d'attaque (ATT&CK)", ai.mitre_analysis],
    ['Déroulé chronologique', ai.timeline_narrative],
  ].filter(([, txt]) => txt && String(txt).trim());
  if (!parts.length) return false;
  doc.addPage(); doc.y = TOP;
  const libelles = libellesNarratif(d.narrativeOrigine);
  sectionTitle(doc, num, libelles.titre, A);
  para(doc, libelles.intro, { color: FAINT, size: 8.5 });
  avertissementIa(doc, d);
  doc.y += 6;
  for (const [label, txt] of parts) {
    ensure(doc, 40);
    // accent tick + label, then justified body
    const ly = doc.y;
    doc.save().rect(MX, ly + 1, 3, 9).fillColor(A).fill().restore();
    doc.font(FB).fontSize(8.5).fillColor(A).text(String(label).toUpperCase(), MX + 9, ly, { characterSpacing: 0.5, lineBreak: false });
    doc.y = ly + 15;
    para(doc, txt, { color: INK, size: 9.5, gap: 14 });
  }
  return true;
}

// ── Analyst free-text notes (explicit — never shown by default) ──────────────

function drawNotes(doc, d, num, A) {
  const { TOP } = geoDe(doc);
  if (d.blocs) {
    if (isRemovedSection(d, 'analyst_note')) removedSectionLine(doc);
    if (!Array.isArray(d.noteBlocs) || !d.noteBlocs.length) return false;
    doc.addPage(); doc.y = TOP;
    sectionTitle(doc, num, "Note de l'analyste", A);
    blocEtiquette(doc, d, 'analyst_note', "Commentaire de l'analyste", d.noteBlocs, A);
    return true;
  }
  const raw = d.analystNotes;
  let items = [];
  if (typeof raw === 'string') { if (raw.trim()) items = [{ title: null, text: raw.trim() }]; }
  else if (Array.isArray(raw)) {
    items = raw
      .map(x => typeof x === 'string' ? { title: null, text: x } : { title: x && x.title, text: x && (x.text || x.note) })
      .filter(x => x.text && String(x.text).trim());
  }
  if (!items.length) return false;
  doc.addPage(); doc.y = TOP;
  sectionTitle(doc, num, "Note de l'analyste", A);
  for (const it of items) callout(doc, it.title || "Commentaire de l'analyste", it.text, A);
  return true;
}

// ── Running header / footer (chrome pass over buffered pages) ─────────────────

function numeroPageAffiche(index, debut, modele) {
  return index - debut + (modele ? 1 : 0);
}

function addChrome(doc, d, A) {
  const { PW, PH, MX, MR, CW } = geoDe(doc);
  const range = doc.bufferedPageRange();
  const cls = (d.classification || 'CONFIDENTIEL').toUpperCase();
  for (let i = range.start; i < range.start + range.count; i++) {
    doc.switchToPage(i);
    if (i === range.start) continue; // skip cover
    const n = i - range.start + 1, totalNoCover = range.count - 1, pageNo = numeroPageAffiche(i, range.start, false);
    doc.save();
    // header
    doc.rect(0, 0, PW, 2).fillColor(A).fillOpacity(0.5).fill().fillOpacity(1);
    doc.fillColor(FAINT).font(FB).fontSize(7).text('HEIMDALL DFIR', MX, 22, { characterSpacing: 1, lineBreak: false });
    doc.fillColor(FAINT).font(FM).fontSize(7).text(cls, 0, 22, { width: PW, align: 'center', lineBreak: false });
    doc.fillColor(FAINT).font(FM).fontSize(7).text(d.caseData.case_number || '', PW - MR - 160, 22, { width: 160, align: 'right', lineBreak: false });
    doc.moveTo(MX, 36).lineTo(PW - MR, 36).lineWidth(0.6).strokeColor(HAIR).stroke();
    // footer
    doc.moveTo(MX, PH - 34).lineTo(PW - MR, PH - 34).lineWidth(0.6).strokeColor(HAIR).stroke();
    doc.fillColor(FAINT).font(FM).fontSize(7);
    doc.text(clip(doc, String(d.footerText || d.org || 'Heimdall DFIR'), CW - 130), MX, PH - 26, { lineBreak: false });
    doc.fillColor(FAINT).font(FM).fontSize(7).text(`Page ${pageNo} / ${totalNoCover}`, PW - MR - 120, PH - 26, { width: 120, align: 'right', lineBreak: false });
    if (d.versionExport) {
      doc.fillColor(FAINT).font(FM).fontSize(7).text(`Version v${d.versionExport.numero} · SHA-256 ${String(d.versionExport.contentHash).slice(0, 16)}… · ${d.versionExport.hashAlgo || 'sha256-c1'} · ${d.versionExport.id || ''}`, MX, PH - 16, { width: CW, lineBreak: false });
    }
    doc.restore();
    void n;
  }
}

// ── Kill chain (ATT&CK phases, weighted coverage, blind spots) ───────────────

function drawKillChain(doc, d, num, A) {
  const { MX, CW, TOP } = geoDe(doc);
  const { TACTICS, weightedCoverage, blindSpots } = require('./killChain');
  const f = (d.bookmarks || []).filter((b) => b.mitre_tactic);
  if (!f.length) return false;
  doc.addPage(); doc.y = TOP;
  const cov = weightedCoverage(f);
  sectionTitle(doc, num, 'Kill Chain ATT&CK', A);
  para(doc, `${cov.covered}/${cov.total} tactiques couvertes par les éléments analysés, présentées dans l'ordre du cycle d'attaque MITRE ATT&CK.`, { color: SUB });
  doc.y += 2;

  const confColor = (c) => ({ high: SEV.FAIBLE, medium: SEV.MOYEN, low: FAINT }[String(c || '')] || FAINT);

  for (const tac of TACTICS) {
    const items = f.filter((x) => x.mitre_tactic === tac);
    if (!items.length) continue;
    subLabel(doc, tac, A);
    for (const it of items) {
      const hasSig = !!it.significance;
      ensure(doc, hasSig ? 26 : 16);
      const y = doc.y;
      doc.save().circle(MX + 4, y + 5, 2.6).fillColor(it.color || A).fill().restore();
      doc.fillColor(INK).font(FB).fontSize(9).text(short(it.title || '', 78), MX + 14, y, { width: CW - 160, lineBreak: false });
      if (it.confidence) chip(doc, MX + CW - 70, y - 2, String(it.confidence).toUpperCase(), confColor(it.confidence));
      let yy = y + 12;
      if (it.mitre_technique) { doc.fillColor(A).font(FMB).fontSize(7.5).text(it.mitre_technique, MX + 14, yy, { lineBreak: false }); }
      if (hasSig) { doc.fillColor(SUB).font(FI).fontSize(8).text(short(it.significance, 108), MX + (it.mitre_technique ? 72 : 14), yy, { width: CW - 90, lineBreak: false }); }
      doc.y = y + (hasSig ? 24 : 14);
    }
    doc.y += 4;
  }

  const gaps = blindSpots(f);
  if (gaps.length) {
    doc.y += 4;
    subLabel(doc, 'Zones aveugles — aucun élément', SEV['ÉLEVÉ']);
    para(doc, gaps.join('   ·   '), { color: FAINT, size: 8.5 });
  }
  return true;
}

// ── Investigation workflow (phases + tasks) ──────────────────────────────────

const PHASE_LABEL = { acquisition: 'Acquisition', examination: 'Examen technique', analysis: 'Analyse & corrélation', reporting: 'Rédaction du rapport' };

function drawWorkflow(doc, d, num, A) {
  const { MX, CW, TOP } = geoDe(doc);
  const steps = d.steps || [];
  if (!steps.length) return false;
  doc.addPage(); doc.y = TOP;
  sectionTitle(doc, num, "Avancement de l'investigation", A);
  const done = steps.filter((s) => s.status === 'done').length;
  para(doc, `${done}/${steps.length} étape(s) terminée(s).`, { color: SUB });
  doc.y += 2;

  const STATUS_COLOR = { todo: FAINT, doing: SEV.MOYEN, done: SEV.FAIBLE, blocked: SEV.CRITIQUE };
  let curPhase = null;
  for (const s of steps) {
    if (s.phase !== curPhase) { curPhase = s.phase; subLabel(doc, PHASE_LABEL[s.phase] || s.phase, A); }
    ensure(doc, 16);
    const y = doc.y;
    chip(doc, MX, y, String(s.status || 'todo').toUpperCase(), STATUS_COLOR[s.status] || FAINT);
    doc.fillColor(INK).font(F).fontSize(9).text(short(s.title || '', 96), MX + 84, y + 2.5, { width: CW - 96, lineBreak: false });
    doc.y = y + 16;
  }
  return true;
}

// ── DFIQ scenarios (attached to the case) ────────────────────────────────────

// Pure transformer: flat query rows (one per answer × evidence pair, LEFT JOINed)
// → grouped scenarios with their ANSWERED-only questions and evidence titles.
function buildDfiqReportData(rows) {
  if (!Array.isArray(rows) || !rows.length) return [];
  const scenarios = [];
  const scenarioByTitle = new Map();
  const questionByKey = new Map(); // `${scenario_title}␟${question_text}` → question obj

  for (const r of rows) {
    if (!r || r.status !== 'answered') continue;

    let scenario = scenarioByTitle.get(r.scenario_title);
    if (!scenario) {
      scenario = { scenario_title: r.scenario_title, questions: [] };
      scenarioByTitle.set(r.scenario_title, scenario);
      scenarios.push(scenario);
    }

    const qKey = `${r.scenario_title}␟${r.question_text}`;
    let question = questionByKey.get(qKey);
    if (!question) {
      question = { text: r.question_text, status: r.status, note: r.note, evidence: [] };
      questionByKey.set(qKey, question);
      scenario.questions.push(question);
    }

    if (r.evidence_title) question.evidence.push(r.evidence_title);
  }

  return scenarios;
}

function drawDfiq(doc, d, num, A) {
  const { MX, CW, TOP } = geoDe(doc);
  const scenarios = d.dfiq || [];
  if (!scenarios.length) return false;
  doc.addPage(); doc.y = TOP;
  sectionTitle(doc, num, 'Scénarios DFIQ', A);
  para(doc, `${scenarios.length} scénario(s) DFIQ traité(s) pour ce cas, questions répondues uniquement.`, { color: SUB });
  doc.y += 2;

  for (const sc of scenarios) {
    subLabel(doc, sc.scenario_title || 'Scénario', A);
    for (const q of sc.questions) {
      const hasNote = !!q.note;
      const hasEv = Array.isArray(q.evidence) && q.evidence.length > 0;
      ensure(doc, 18 + (hasNote ? 12 : 0) + (hasEv ? 12 : 0));
      const y = doc.y;
      doc.fillColor(INK).font(FB).fontSize(9).text(short(q.text || '', 100), MX, y, { width: CW, lineGap: 1.5 });
      let yy = doc.y + 2;
      if (hasNote) {
        doc.fillColor(SUB).font(FI).fontSize(8).text(short(q.note, 130), MX, yy, { width: CW, lineBreak: false });
        yy += 12;
      }
      if (hasEv) {
        doc.fillColor(FAINT).font(FM).fontSize(7.5).text(`Preuves : ${q.evidence.map(e => short(e, 40)).join('   ·   ')}`, MX, yy, { width: CW, lineBreak: false });
        yy += 12;
      }
      doc.y = yy + 4;
    }
    doc.y += 4;
  }
  return true;
}

// ── Entry point ──────────────────────────────────────────────────────────────

const STATUT_SOURCE = {
  resolue: null,
  supprimee: 'preuve supprimée',
  introuvable: 'preuve introuvable dans ce dossier',
  hors_dossier: 'source hors dossier, non résolue',
};

function drawSources(doc, d, num, A) {
  const { MX, CW, TOP } = geoDe(doc);
  const sources = d.sources || [];
  if (!sources.length) return false;
  doc.addPage(); doc.y = TOP;
  sectionTitle(doc, num, 'Sources', A);
  para(doc, "Chaque renvoi [n] du rapport renvoie à la ligne correspondante. Nom, empreinte SHA-256 et type de preuve : vérifiés dans la base du dossier au moment de la génération. Paramètres du renvoi : saisis par l'analyste, non vérifiés contre les données.", { color: FAINT, size: 8.5 });
  doc.y += 4;
  for (const s of sources) {
    ensure(doc, 44);
    const statut = STATUT_SOURCE[s.statut];
    doc.fillColor(INK).font(FB).fontSize(9.5).text(`[${s.n}]  ${s.preuve || statut || ''}`, MX, doc.y, { width: CW });
    if (s.preuve && statut) para(doc, statut, { color: SUB, size: 8.5, gap: 2 });
    if (s.type) para(doc, `type de preuve : ${s.type}`, { color: SUB, size: 8.5, x: MX + 18, width: CW - 18, gap: 2 });
    if (s.statut === 'resolue') doc.fillColor(SUB).font(FM).fontSize(7.5).text(s.sha256 ? `SHA-256 ${s.sha256}` : 'SHA-256 non enregistré', MX + 18, doc.y + 1, { width: CW - 18 });
    if (s.element) para(doc, `paramètres du renvoi : ${s.element}`, { color: SUB, size: 8.5, x: MX + 18, width: CW - 18, gap: 2 });
    doc.y += 6;
  }
  return true;
}

const MENTIONS_ANNEXE_MAX = 500;

function drawMentions(doc, d, num, A) {
  const { MX, CW, TOP } = geoDe(doc);
  const annexe = d.mentionsAnnexe;
  if (!annexe || !Array.isArray(annexe.lignes) || !annexe.lignes.length) return false;
  doc.addPage(); doc.y = TOP;
  sectionTitle(doc, num + (d.sources && d.sources.length ? 1 : 0), 'Annexe — Éléments du dossier mentionnés', A);
  para(doc, `État vérifié dans la base du dossier le ${formatUtcDateTime(annexe.verifieLe)} à la génération. Le contenu versionné n'est pas modifié.`, { color: FAINT, size: 8.5 });
  doc.y += 4;
  const lignes = annexe.lignes.slice(0, MENTIONS_ANNEXE_MAX);
  const autres = Math.max(0, Number(annexe.autres) || 0) + (annexe.lignes.length - lignes.length);
  for (const l of lignes) {
    ensure(doc, 34);
    doc.fillColor(INK).font(FM).fontSize(9).text(nettoyerTexteUnicode(l.libelle), MX, doc.y, { width: CW });
    para(doc, `${l.type} · ${l.etat}`, { color: SUB, size: 8.5, x: MX + 18, width: CW - 18, gap: 6 });
  }
  if (autres > 0) {
    ensure(doc, 34);
    doc.fillColor(INK).font(FM).fontSize(9).text(`… et ${autres} autres mentions`, MX, doc.y, { width: CW });
    para(doc, 'non vérifié', { color: SUB, size: 8.5, x: MX + 18, width: CW - 18, gap: 6 });
  }
  return true;
}

const LIBELLE_CLE = {
  executive_summary: 'Synthèse exécutive',
  key_findings: 'Découvertes principales',
  ioc_analysis: 'Analyse des indicateurs (IOC)',
  mitre_analysis: "Techniques & chaîne d'attaque (ATT&CK)",
  timeline_narrative: 'Déroulé chronologique',
  recommendations: 'Recommandations',
  analyst_note: "Note de l'analyste",
};

const MENTION_VIDE = 'Section obligatoire non renseignée.';

function blocsDeCle(d, cle) {
  const b = cle === 'analyst_note' ? d.noteBlocs : d.blocs && d.blocs[cle];
  return Array.isArray(b) && b.length ? b : null;
}

function drawSectionsModele(doc, d, sections, A, num) {
  const { MX } = geoDe(doc);
  const dansModele = new Set(sections.map((s) => s.cle));
  definirSection(doc, num);
  const etiquette = (label) => {
    ensure(doc, 40);
    repererDoc(doc, { type: 'section', numero: null, texte: String(label), y: doc.y });
    const ly = doc.y;
    doc.save().rect(MX, ly + 1, 3, 9).fillColor(A).fill().restore();
    doc.font(FB).fontSize(8.5).fillColor(A).text(String(label).toUpperCase(), MX + 9, ly, { characterSpacing: 0.5, lineBreak: false });
    doc.y = ly + 15;
  };
  const written = EXTRA_KEYS.filter((cle) => !dansModele.has(cle) && extraBlocks(d, cle))
    .map((cle) => ({ cle, titre: '', obligatoire: false, reliee: true }));
  let entries = [...sections, ...written];
  if (d.sectionOrder) {
    const byKey = new Map(entries.map((s) => [s.cle, s]));
    const fixed = new Set(entries.filter((s) => !s.reliee).map((s) => s.cle));
    entries = orderSections(d.sectionOrder, [...byKey.keys()], fixed).map((cle) => byKey.get(cle));
  }
  let ia = false;
  for (const s of entries) {
    const extra = s.reliee && EXTRA_KEYS.includes(s.cle);
    const titre = nettoyerTexteUnicode(extra ? (d.sectionTitles?.[s.cle] || s.titre || UNTITLED_SECTION) : s.titre);
    if (s.reliee && isHiddenSection(d, s.cle)) {
      // A withheld added section leaves neither its title nor its place.
      if (!extra && isRemovedSection(d, s.cle)) removedSectionLine(doc);
    } else if (s.reliee) {
      const blocs = blocsDeCle(d, s.cle);
      if (blocs) {
        blocEtiquette(doc, d, s.cle, titre, blocs, A, { repere: true, wrap: extra });
        ia = true;
      } else if (s.obligatoire) {
        etiquette(titre);
        para(doc, MENTION_VIDE, { color: FAINT, size: 8.5, gap: 14 });
      }
    } else if (s.texte_fixe) {
      etiquette(titre);
      para(doc, nettoyerTexteUnicode(s.texte_fixe), { color: INK, size: 9.5, gap: 14 });
    }
  }
  if (ia) avertissementIa(doc, d);
  const autres = CLES_SECTIONS.filter((cle) => cle !== 'executive_summary' && !dansModele.has(cle) && (blocsDeCle(d, cle) || isRemovedSection(d, cle)));
  if (!autres.length) return false;
  sectionTitle(doc, num, 'Autres sections', A);
  for (const cle of autres) {
    if (isRemovedSection(d, cle)) removedSectionLine(doc);
    else blocEtiquette(doc, d, cle, LIBELLE_CLE[cle] || cle, blocsDeCle(d, cle), A);
  }
  return true;
}

const CLES_REGLAGES = ['table_matieres', 'liste_figures', 'titres_numerotes'];
const TITRE_SOMMAIRE = 'Table des matières';
const TITRE_FIGURES = 'Liste des figures et des tableaux';
const HAUTEUR_TITRE_SOMMAIRE = 34;
const HAUTEURS_ENTREE = [17, 14.5, 13.5];
const RETRAITS_ENTREE = [0, 12, 24];
const TAILLES_ENTREE = [9.5, 9, 8.5];
const ESPACE_ENTRE_LISTES = 10;

function reglagesDe(d) {
  const brut = d.miseEnPage && typeof d.miseEnPage === 'object' ? d.miseEnPage : {};
  const reglages = {};
  for (const cle of CLES_REGLAGES) reglages[cle] = brut[cle] === true;
  return reglages;
}

function collecteur(final) {
  const entrees = [];
  return {
    entrees,
    ajouter(doc, entree) {
      const id = `hd-${entrees.length}`;
      entrees.push({ ...entree, id, index: indexPage(doc) });
      if (final) doc.addNamedDestination(id, 'XYZ', geoDe(doc).MX, entree.y === undefined ? doc.y : entree.y, null);
    },
  };
}

function libelleEntree(e, reglages) {
  if (e.type === 'figure') return `Figure ${e.numero} : ${e.texte}`;
  if (e.type === 'tableau') return `Tableau ${e.numero} : ${e.texte}`;
  const affiche = e.type === 'section' || reglages.titres_numerotes;
  const numero = affiche && e.numero !== null && e.numero !== undefined ? `${e.numero}  ` : '';
  return numero + e.texte;
}

function lignesSommaire(entrees, reglages) {
  const lignes = [];
  if (reglages.table_matieres) {
    lignes.push({ genre: 'titre', texte: TITRE_SOMMAIRE });
    for (const e of entrees) {
      if (e.type === 'section') lignes.push({ genre: 'entree', e, niveau: 0 });
      else if (e.type === 'titre' && e.niveau <= 2) lignes.push({ genre: 'entree', e, niveau: e.niveau });
    }
  }
  if (reglages.liste_figures) {
    const figures = entrees.filter((e) => e.type === 'figure' && e.texte);
    const tableaux = entrees.filter((e) => e.type === 'tableau' && e.texte);
    if (figures.length + tableaux.length > 0) {
      lignes.push({ genre: 'titre', texte: TITRE_FIGURES });
      for (const e of [...figures, ...tableaux]) lignes.push({ genre: 'entree', e, niveau: 0, simple: true });
    }
  }
  return lignes;
}

function planifierSommaire(lignes, geo) {
  const pages = [];
  let page = null;
  let y = 0;
  const nouvelle = () => { page = []; pages.push(page); y = geo.TOP; };
  for (const ligne of lignes) {
    if (!page) nouvelle();
    const h = ligne.genre === 'titre' ? HAUTEUR_TITRE_SOMMAIRE : HAUTEURS_ENTREE[ligne.simple ? 0 : ligne.niveau];
    const garde = ligne.genre === 'titre' ? h + HAUTEURS_ENTREE[0] * 2 : h;
    if (y + garde > geo.BOTTOM) nouvelle();
    else if (ligne.genre === 'titre' && page.length > 0) y += ESPACE_ENTRE_LISTES;
    page.push({ ligne, y });
    y += h;
  }
  return pages;
}

function tronquerPour(doc, texte, largeur) {
  if (doc.widthOfString(texte) <= largeur) return texte;
  let fin = texte.length;
  while (fin > 1 && doc.widthOfString(`${texte.slice(0, fin)}…`) > largeur) fin -= 1;
  return `${texte.slice(0, fin)}…`;
}

function dessinerLigneSommaire(doc, { ligne, y }, reglages, modele, A) {
  const { MX, CW } = geoDe(doc);
  if (ligne.genre === 'titre') {
    doc.fillColor(INK).font(FB).fontSize(14).text(ligne.texte, MX, y, { width: CW, lineBreak: false });
    doc.save().moveTo(MX, y + 22).lineTo(MX + CW, y + 22).lineWidth(0.8).strokeColor(HAIR).stroke().restore();
    return;
  }
  const niveau = ligne.simple ? 0 : ligne.niveau;
  const taille = TAILLES_ENTREE[niveau];
  const police = !ligne.simple && niveau === 0 ? FB : F;
  const x0 = MX + RETRAITS_ENTREE[niveau];
  const numero = String(numeroPageAffiche(ligne.e.index, 0, modele));
  doc.font(F).fontSize(taille);
  const largeurNumero = doc.widthOfString(numero);
  doc.font(police).fontSize(taille);
  const texte = tronquerPour(doc, nettoyerTexteUnicode(libelleEntree(ligne.e, reglages)), CW - RETRAITS_ENTREE[niveau] - largeurNumero - 26);
  doc.fillColor(INK).text(texte, x0, y, { lineBreak: false });
  const finTexte = x0 + doc.widthOfString(texte);
  doc.font(F).fontSize(taille);
  const debutPoints = finTexte + 5;
  const finPoints = MX + CW - largeurNumero - 5;
  const pas = doc.widthOfString('.') + 1.5;
  const nombre = Math.floor((finPoints - debutPoints) / pas);
  if (nombre > 2) doc.fillColor(FAINT).text('.'.repeat(nombre), debutPoints, y, { lineBreak: false, characterSpacing: 1.5 });
  doc.fillColor(INK).font(F).fontSize(taille).text(numero, MX + CW - largeurNumero, y, { lineBreak: false });
  doc.goTo(MX, y - 1, CW, HAUTEURS_ENTREE[niveau], ligne.e.id);
  void A;
}

function remplirSommaire(doc, passe, modele, A) {
  const geo = geoDe(doc);
  const pages = planifierSommaire(lignesSommaire(passe.reperes.entrees, passe.reglages), geo);
  const derniere = indexPage(doc);
  pages.slice(0, passe.pagesSommaire).forEach((page, k) => {
    doc.switchToPage(1 + k);
    for (const placement of page) dessinerLigneSommaire(doc, placement, passe.reglages, modele, A);
  });
  doc.switchToPage(derniere);
}

function reserverSommaire(doc, passe) {
  if (passe.mode !== 'final') return;
  for (let k = 0; k < passe.pagesSommaire; k++) doc.addPage();
}

function finaliserStructure(doc, passe, modele, A) {
  dessinerNotes(doc);
  if (passe.mode === 'final' && passe.pagesSommaire > 0) remplirSommaire(doc, passe, modele, A);
}

function renderModele(doc, d, A, contenu, passe) {
  const mesure = passe.mode === 'mesure';
  const diffusion = d.diffusion === 'finale' ? 'finale' : 'brouillon';
  const images = d.images instanceof Map ? d.images : new Map();
  const sec = d.activeSections || new Set();
  const polices = {};
  const pb = d.styleBlocs && d.styleBlocs.polices;
  if (pb && typeof pb.normal === 'string') polices.police = pb.normal;
  if (pb && typeof pb.gras === 'string') polices.policeGrasse = pb.gras;

  const geo = geometrie(contenu);
  doc.heimdallGeo = geo;
  let ouvert = { ignores: [] };
  if (mesure) doc.addPage();
  else ouvert = ouvrirRapport(doc, contenu, d, images, diffusion, polices);
  reserverSommaire(doc, passe);
  const sections = sectionsDuModele(contenu);
  const dExec = d.blocs ? { ...d, blocs: { ...d.blocs, executive_summary: [] } } : d;
  if (dExec.distribution) dExec.distribution = { ...d.distribution, removedSections: d.distribution.removedSections.filter((k) => k !== 'executive_summary') };
  drawInterimChanges(doc, d, A);
  drawExecutive(doc, sections.some((s) => s.cle === 'executive_summary') ? dExec : d, A);

  let n = 2;
  if (drawSectionsModele(doc, d, sections, A, n)) n++;
  if (sec.has('mitre') && drawMitre(doc, d, n, A)) n++;
  if (sec.has('killchain') && drawKillChain(doc, d, n, A)) n++;
  if (sec.has('workflow') && drawWorkflow(doc, d, n, A)) n++;
  if (sec.has('dfiq') && drawDfiq(doc, d, n, A)) n++;
  if ((sec.has('hayabusa') || sec.has('sigma') || sec.has('yara')) && drawFindings(doc, d, n, A)) n++;
  if (sec.has('iocs') && drawIocs(doc, d, n, A)) n++;
  if (sec.has('timeline') && drawTimeline(doc, d, n, A)) n++;
  if (sec.has('evidence') || sec.has('custody')) { if (drawEvidence(doc, d, n, A)) n++; }

  const annexesDes = doc.bufferedPageRange().count;
  legendeNature(doc, d);
  drawSources(doc, d, n, A);
  drawMentions(doc, d, n, A);
  mentionNeutralisation(doc, d);
  removalTotal(doc, d);

  finaliserStructure(doc, passe, true, A);
  if (mesure) return { logosIgnores: [], sectionsVides: [] };
  const ferme = fermerRapport(doc, contenu, d, { geo, diffusion, annexesDes, images, apercu: d.apercu === true, ...polices });
  distributionStamp(doc, d);
  const vus = new Set();
  const logosIgnores = [];
  for (const ig of [...ouvert.ignores, ...ferme.ignores]) {
    const cle = `${ig.asset}:${ig.raison}`;
    if (vus.has(cle)) continue;
    vus.add(cle);
    logosIgnores.push(ig);
  }
  const etat = { ...(d.blocs || {}), analyst_note: d.noteBlocs || [] };
  return { logosIgnores, sectionsVides: sectionsVides({ blocs: etat }, contenu) };
}

function rendreUnePasse(doc, donnees, passe) {
  if (donnees.modeleContenu?.report_margins_mm) doc.heimdallGeo = geometrie(donnees.modeleContenu);
  const { TOP } = geoDe(doc);
  const mesure = passe.mode === 'mesure';
  const d = { ...donnees, budgetPages: { pages: 0, max: donnees.pagesMax || PAGES_MAX, marque: false } };
  const A = (d.accentColor && /^#([0-9a-f]{6})$/i.test(d.accentColor) && d.accentColor.toLowerCase() !== '#00d4ff') ? d.accentColor : '#6E56CF';
  const sec = d.activeSections || new Set();
  if (d.neutralisation) d.styleBlocs = { ...(d.styleBlocs || STYLE_BLOCS), confiance: d.neutralisation.confiance || { domaines: [], plages: [] } };
  d.suggestionsEnAttente = compterSuggestionsRendues(d);
  d.styleBlocs = { ...(d.styleBlocs || STYLE_BLOCS), diffusion: d.diffusion === 'finale' ? 'finale' : 'brouillon', accent: A };

  if (d.neutralisation && d.modeleContenu) d.modeleContenu = neutraliserModeleContenu(d.modeleContenu, d.neutralisation.confiance);

  configurerStructure(doc, { reglages: passe.reglages, reperes: passe.reperes, mesure });

  if (d.versionExport) {
    doc.info.HeimdallVersion = String(d.versionExport.numero);
    doc.info.HeimdallContentSha256 = String(d.versionExport.contentHash);
    doc.info.HeimdallVersionId = String(d.versionExport.id || '');
    doc.info.HeimdallHashAlgo = String(d.versionExport.hashAlgo || 'sha256-c1');
  }

  const contenu = d.modeleContenu;
  if (estPersonnalise(contenu)) return renderModele(doc, d, A, contenu, passe);

  if (!mesure) drawCover(doc, d, A);
  reserverSommaire(doc, passe);
  drawInterimChanges(doc, d, A);
  drawExecutive(doc, d, A);

  let n = 2;
  if (drawAiAnalysis(doc, d, n, A)) n++;   // consolidated AI narrative — ties every generated part together
  if (drawNotes(doc, d, n, A)) n++;        // explicit analyst notes — printed "on top", not gated by sections
  n = drawExtraSections(doc, d, n, A);
  if (sec.has('mitre') && drawMitre(doc, d, n, A)) n++;
  if (sec.has('killchain') && drawKillChain(doc, d, n, A)) n++;
  if (sec.has('workflow') && drawWorkflow(doc, d, n, A)) n++;
  if (sec.has('dfiq') && drawDfiq(doc, d, n, A)) n++;
  if ((sec.has('hayabusa') || sec.has('sigma') || sec.has('yara')) && drawFindings(doc, d, n, A)) n++;
  if (sec.has('iocs') && drawIocs(doc, d, n, A)) n++;
  if (sec.has('timeline') && drawTimeline(doc, d, n, A)) n++;
  if (sec.has('evidence') || sec.has('custody')) { if (drawEvidence(doc, d, n, A)) n++; }

  if (isRemovedSection(d, 'recommendations')) removedSectionLine(doc);
  if (d.blocs ? blocsDe(d, 'recommendations') : d.aiNarrative?.recommendations) {
    doc.addPage(); doc.y = TOP;
    sectionTitle(doc, n, 'Recommandations', A);
    if (d.blocs) blocEtiquette(doc, d, 'recommendations', libellesNarratif(d.narrativeOrigine).remediation, d.blocs.recommendations, A);
    else callout(doc, libellesNarratif(d.narrativeOrigine).remediation, d.aiNarrative.recommendations, A);
    avertissementIa(doc, d);
    n++;
  }

  legendeNature(doc, d);
  drawSources(doc, d, n, A);
  drawMentions(doc, d, n, A);
  mentionNeutralisation(doc, d);
  removalTotal(doc, d);

  finaliserStructure(doc, passe, false, A);
  if (mesure) return { logosIgnores: [], sectionsVides: [] };
  addChrome(doc, d, A);
  if (d.diffusion === 'brouillon') dessinerFiligrane(doc, null, geoDe(doc));
  if (d.apercu === true) dessinerMarqueApercu(doc, geoDe(doc));
  distributionStamp(doc, d);
  return { logosIgnores: [], sectionsVides: [] };
}

function fabriquerJetable(doc, donnees) {
  if (typeof donnees.fabriqueDoc === 'function') return donnees.fabriqueDoc();
  const contenu = donnees.modeleContenu;
  if (estPersonnalise(contenu)) {
    const geo = geometrie(contenu);
    return new PDFDocument({ size: [geo.PW, geo.PH], margin: 0, bufferPages: true, autoFirstPage: false });
  }
  return new PDFDocument({ size: 'A4', margin: 0, bufferPages: true });
}

function renderReport(doc, donnees) {
  const reglages = reglagesDe(donnees);
  if (!reglages.table_matieres && !reglages.liste_figures) {
    return rendreUnePasse(doc, donnees, { mode: 'direct', reglages, reperes: null });
  }
  const jetable = fabriquerJetable(doc, donnees);
  const mesure = collecteur(false);
  rendreUnePasse(jetable, donnees, { mode: 'mesure', reglages, reperes: mesure });
  const geo = geoDe(jetable);
  const pagesSommaire = planifierSommaire(lignesSommaire(mesure.entrees, reglages), geo).length;
  return rendreUnePasse(doc, donnees, { mode: 'final', reglages, reperes: collecteur(true), pagesSommaire });
}

module.exports = {
  fitColumns, table, renderReport, buildDfiqReportData,
  aiWarningText, distributionNotices, removalTotalText, distributionStampText, executiveFigures, analystTimeline, extraBlocks, blocsDe, blocsDeCle,
  isHiddenSection, isRemovedSection, short, reglagesDe, compterSuggestionsRendues, fmtDate, fmtDay,
  NOTE_IA, MENTION_NEUTRALISATION, STATUT_SOURCE, LIBELLE_CLE, MENTION_VIDE, PHASE_LABEL, MENTIONS_ANNEXE_MAX,
};
