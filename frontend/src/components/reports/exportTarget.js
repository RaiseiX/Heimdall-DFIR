import { AUDIENCES, TLP_LEVELS, TLP_LABELS, isTlpLevel } from './collab/restriction.js';

export const FULL_TARGET = Object.freeze({ audience: null, tlp: null });
export const PDF = 'pdf';
export const WORD = 'docx';
export const FORMATS = [PDF, WORD];
const MIME_TYPES = { [PDF]: 'application/pdf', [WORD]: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document' };
export const formatOf = (report) => (report?.format === WORD ? WORD : PDF);
const HEX = /^[0-9a-f]{64}$/;
const ANNEX_LISTED_MAX = 50;

export const isTargeted = (target) => Boolean(target && (target.audience || target.tlp));

export const targetParams = (target) => ({
  ...(target?.audience ? { audience: target.audience } : {}),
  ...(target?.tlp ? { tlp: target.tlp } : {}),
});

export const targetKey = (target) => `${target?.audience || 'full'}:${target?.tlp || 'report'}`;

export const audienceLabel = (t, audience) => (AUDIENCES.includes(audience)
  ? t(`casedetail.redaction.restriction.audience_${audience}`)
  : t('casedetail.report_export.audience_full'));

export const targetLabel = (t, target) => [audienceLabel(t, target?.audience), target?.tlp ? TLP_LABELS[target.tlp] : null].filter(Boolean).join(' · ');

export const isBelowReportTlp = (tlp, reportTlp) => isTlpLevel(tlp) && isTlpLevel(reportTlp) && TLP_LEVELS.indexOf(tlp) < TLP_LEVELS.indexOf(reportTlp);

const strings = (value) => (Array.isArray(value) ? value.filter((x) => typeof x === 'string') : null);

export function readRemovalReport(raw) {
  const sections = strings(raw?.removed_sections);
  const bySection = raw?.removed_passages?.by_section;
  const annex = raw?.annex_items;
  if (!sections || !bySection || typeof bySection !== 'object' || !annex || !Number.isInteger(annex.total) || !Array.isArray(annex.items)) return null;
  const incomplete = annex.incomplete === true;
  const digest = typeof annex.digest === 'string' && HEX.test(annex.digest) ? annex.digest : null;
  const repeated = {
    total: Number.isInteger(raw.repeated_text?.total) ? raw.repeated_text.total : 0,
    sections: strings(raw.repeated_text?.sections) ?? [],
  };
  if ((annex.total > 0 || incomplete || repeated.total > 0) && !digest) return null;
  return {
    audience: typeof raw.audience === 'string' ? raw.audience : null,
    tlp: isTlpLevel(raw.tlp) ? raw.tlp : null,
    reportTlp: isTlpLevel(raw.report_tlp) ? raw.report_tlp : null,
    removedSections: sections,
    passages: Object.entries(bySection).filter(([, count]) => Number.isInteger(count) && count > 0).map(([section, count]) => ({ section, count })),
    annex: {
      total: annex.total,
      items: annex.items.filter((i) => i && typeof i.label === 'string').slice(0, ANNEX_LISTED_MAX),
      digest,
      incomplete,
    },
    repeated,
  };
}

export const needsAnnexConfirmation = (report) => Boolean(report)
  && (report.annex.total > 0 || report.annex.incomplete || report.repeated.total > 0);

export const removesContent = (report) => Boolean(report)
  && (report.removedSections.length > 0 || report.passages.length > 0 || needsAnnexConfirmation(report));

export const matchesTarget = (report, target) => Boolean(report)
  && report.audience === (target.audience || 'full') && (!target.tlp || report.tlp === target.tlp);

export async function loadRemovalReport(api, caseId, target) {
  try {
    const { data } = await (isTargeted(target) ? api.verificationFinale(caseId, target) : api.verificationFinale(caseId));
    const report = readRemovalReport(data?.export);
    if (isTargeted(target) && !matchesTarget(report, target)) return { report: null, error: 'error' };
    return { report, error: null };
  } catch (e) {
    if (e?.response?.data?.code === 'tlp_below_report') return { report: null, error: 'tlp_below_report' };
    return { report: null, error: e?.response?.status === 503 ? 'timeout' : 'error' };
  }
}

export function serverFilename(headers) {
  const header = headers?.['content-disposition'];
  if (typeof header !== 'string') return null;
  let name = null;
  const extended = /filename\*=UTF-8''([^;]+)/i.exec(header);
  if (extended) {
    try { name = decodeURIComponent(extended[1].trim()); } catch { name = null; }
  }
  if (!name) name = /filename="([^"]*)"/i.exec(header)?.[1] ?? null;
  return name ? name.replace(/[/\\]/g, '_') : null;
}

export function saveBlob(blob, filename, type = MIME_TYPES[filename.endsWith(`.${WORD}`) ? WORD : PDF]) {
  const url = window.URL.createObjectURL(new Blob([blob], { type }));
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  window.URL.revokeObjectURL(url);
}
