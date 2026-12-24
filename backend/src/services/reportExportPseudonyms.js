const { contenuValide, estTypeAnalyse } = require('./reportAnalysesModele');
const { CLES_EXCLUES, CLES_TEXTE_MODELE } = require('./reportExportNeutralisation');
const { CHAMPS_DYNAMIQUES } = require('./reportTemplates');

const STRUCTURE_KEYS = new Set([
  'type', 'cle', 'tone', 'nature', 'Keywords',
  'severity', 'level', 'status', 'priority', 'risk_level', 'ioc_type', 'event_type', 'artifact_type',
]);
// Every other value of a frozen analysis is a fixed one that the renderer checks.
const ANALYSIS_TEXT_KEYS = new Set(['auteur', 'libelle', 'nom', 'hote', 'utilisateur', 'description', 'source']);
// Never printed, and large enough to slow the export down.
const DROPPED_KEYS = new Set(['raw', 'sample_events']);
const UNREAD_KEYS = new Set(['versionExport', 'styleBlocs', 'images', 'activeSections', 'sectionOrder', 'distribution', 'narrativeOrigine', 'narrativeModel', 'diffusion', 'iaNonValidee', 'accentColor']);
const DEPTH_MAX = 60;
const LABEL_RE = /Utilisateur [A-Z]{1,3}(?![\p{L}\p{N}])/gu;

const isPlain = (v) => v !== null && typeof v === 'object' && [Object.prototype, null].includes(Object.getPrototypeOf(v));
const isSkipped = (key, inAnalysis) => STRUCTURE_KEYS.has(key) || CLES_EXCLUES.test(key) || (inAnalysis && !ANALYSIS_TEXT_KEYS.has(key));
// The renderer fills {fields} of a template itself, from data already replaced.
const FIELD_RE = new RegExp(`(\\{\\{(?:${CHAMPS_DYNAMIQUES.join('|')})\\}\\})`);
const outsideFields = (text, change) => text.split(FIELD_RE).map((part, i) => (i % 2 ? part : change(part))).join('');
const isSpanList = (v) => Array.isArray(v) && v.length > 0 && v.every((s) => isPlain(s) && typeof s.text === 'string' && !('type' in s));

function tooDeep(depth) {
  // Data this deep cannot be checked, so it must not reach the PDF.
  if (depth > DEPTH_MAX) throw new Error('Export data is nested too deeply');
}

function pseudonymizeExport(data, replacer) {
  function object(source, depth, inAnalysis) {
    if (source.type === 'blocAnalyse') {
      const a = source.analyse;
      if (!isPlain(a) || !estTypeAnalyse(a.type) || !isPlain(a.contenu) || !contenuValide(a.type, a.contenu)) {
        throw new Error('Invalid frozen analysis in export');
      }
      inAnalysis = true;
    }
    return Object.fromEntries(Object.entries(source).filter(([key]) => !DROPPED_KEYS.has(key)).map(([key, value]) =>
      [key, isSkipped(key, inAnalysis) && typeof value === 'string' ? value : walk(value, depth + 1, inAnalysis)]));
  }

  function walk(value, depth, inAnalysis = false) {
    tooDeep(depth);
    if (typeof value === 'string') return replacer.replace(value);
    if (isSpanList(value)) {
      return replacer.replaceSpans(value).map((span) => {
        const { text, note, link, ...rest } = span;
        const output = { ...object(rest, depth), text };
        if (note !== undefined) output.note = note;
        if (link !== undefined && !(typeof link === 'string' && replacer.matches(link))) output.link = link;
        return output;
      });
    }
    if (Array.isArray(value)) return value.map((v) => walk(v, depth + 1, inAnalysis));
    return isPlain(value) ? object(value, depth, inAnalysis) : value;
  }

  function template(value, depth) {
    tooDeep(depth);
    if (Array.isArray(value)) return value.map((v) => template(v, depth + 1));
    if (!isPlain(value)) return value;
    return Object.fromEntries(Object.entries(value).map(([key, v]) =>
      [key, typeof v === 'string' && CLES_TEXTE_MODELE.has(key) ? outsideFields(v, replacer.replace) : template(v, depth + 1)]));
  }

  return Object.fromEntries(Object.entries(data).map(([key, value]) => {
    if (UNREAD_KEYS.has(key)) return [key, value];
    if (key === 'network') return [key, []];
    return [key, key === 'modeleContenu' ? template(value, 0) : walk(value, 0)];
  }));
}

function residualNames(data, replacer) {
  const matches = (text) => replacer.matches(text.replace(LABEL_RE, ' | '));

  function found(value, depth, textKeysOnly, inAnalysis = false) {
    tooDeep(depth);
    if (typeof value === 'string') return !textKeysOnly && matches(value);
    if (isSpanList(value) && matches(value.map((s) => s.text).join(''))) return true;
    if (Array.isArray(value)) return value.some((v) => found(v, depth + 1, textKeysOnly, inAnalysis));
    if (!isPlain(value)) return false;
    const analysis = inAnalysis || value.type === 'blocAnalyse';
    return Object.entries(value).some(([key, v]) => {
      if (textKeysOnly) return typeof v === 'string' ? CLES_TEXTE_MODELE.has(key) && v.split(FIELD_RE).some((part, i) => i % 2 === 0 && matches(part)) : found(v, depth + 1, true);
      if (key === 'link' && typeof v === 'string') return matches(v);
      return isSkipped(key, analysis) && typeof v === 'string' ? false : found(v, depth + 1, false, analysis);
    });
  }

  return Object.entries(data)
    .filter(([key, value]) => !UNREAD_KEYS.has(key) && found(value, 0, key === 'modeleContenu'))
    .map(([key]) => key)
    .sort();
}

module.exports = { pseudonymizeExport, residualNames };
