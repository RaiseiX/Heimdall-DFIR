const logger = require('../config/logger').default;
const { ELEVATED } = require('../middleware/caseAccess');
const templatesStore = require('./reportTemplatesStore');
const { configDepuisContenu } = require('./reportTemplates');
const { resolveAudienceTemplate } = require('./reportAudienceTemplates');
const { ALL_DATA_SECTIONS } = require('./reportExportTarget');
const { MAX_PRESENTATION_CARACTERES } = require('./reportExportRequest');

function presentationDuGabarit(v) {
  if (typeof v === 'string') return v.slice(0, MAX_PRESENTATION_CARACTERES);
  if (typeof v === 'number' || typeof v === 'boolean') return String(v).slice(0, MAX_PRESENTATION_CARACTERES);
  return undefined;
}

const RE_ID_MODELE = /^\d{1,9}$/;

function idModeleClient(v) {
  if (typeof v === 'number' && Number.isInteger(v) && v > 0 && v <= 999999999) return v;
  if (typeof v === 'string' && RE_ID_MODELE.test(v) && Number(v) > 0) return Number(v);
  return null;
}

async function configDuModele(pool, templateId, contenu) {
  let extras = {};
  try {
    const { rows } = await pool.query('SELECT config FROM report_templates WHERE id = $1', [templateId]);
    const stockee = rows[0] && rows[0].config;
    if (stockee && typeof stockee === 'object' && typeof stockee.use_ai === 'boolean') extras = { use_ai: stockee.use_ai };
  } catch (err) {
    logger.warn('[report] template options unavailable:', err && err.message);
  }
  return configDepuisContenu(contenu, extras);
}

async function choisirModeleExport(pool, caseId, templateIdClient, user) {
  if (templateIdClient !== undefined && templateIdClient !== null && templateIdClient !== '') {
    const id = idModeleClient(templateIdClient);
    if (id === null) return null;
    const modele = await templatesStore.lireModele(pool, id);
    if (!modele || !modele.revision) return null;
    if (modele.archive_le && !ELEVATED.has(user.role)) return null;
    const stockee = modele.config && typeof modele.config === 'object' ? modele.config : {};
    const extras = typeof stockee.use_ai === 'boolean' ? { use_ai: stockee.use_ai } : {};
    return { revisionId: modele.revision.id, templateId: modele.id, config: configDepuisContenu(modele.revision.contenu, extras), contenu: modele.revision.contenu };
  }
  const resolu = await templatesStore.resoudreModele(pool, caseId);
  return { revisionId: resolu.revision_id, templateId: resolu.template_id, config: await configDuModele(pool, resolu.template_id, resolu.contenu), contenu: resolu.contenu };
}

async function modeleDuPublic(pool, caseId, audience) {
  const r = await resolveAudienceTemplate(pool, caseId, audience);
  return { revisionId: r.revision_id, templateId: r.template_id, config: await configDuModele(pool, r.template_id, r.contenu), contenu: r.contenu };
}

// Final and targeted exports follow the approved template only: request overrides are ignored.
function exportPresentation(config, body, { overridable }) {
  const own = overridable ? body : {};
  const sections = Array.isArray(own.sections) && own.sections.length > 0 ? own.sections : (config?.sections || ALL_DATA_SECTIONS);
  return {
    activeSections: new Set(sections),
    org: own.organization || presentationDuGabarit(config?.organization) || 'Heimdall DFIR',
    classification: own.classification || presentationDuGabarit(config?.classification) || 'CONFIDENTIEL',
    footerText: (own.footer_text ?? presentationDuGabarit(config?.footer_text)) || '',
    accentColor: own.color_accent || config?.color_accent || '#00d4ff',
  };
}

module.exports = { choisirModeleExport, modeleDuPublic, exportPresentation };
