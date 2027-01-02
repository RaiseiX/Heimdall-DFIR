const logger = require('../config/logger').default;
const notebookDocs = require('./notebookDocs');
const { resolveForCase } = require('./aiProviders/resolver');
const { toPublicAiError } = require('./aiProviders/publicError');
const { origineDuNarratif } = require('./reportNarrative');
const { narratifRedige, texteVersBlocs } = require('./reportRichText');
const { brouillonDepuisEtat } = require('./reportBrouillonEtat');
const { SECTIONS_NARRATIF } = require('./reportDraftMigration');
const { EXTRA_KEYS } = require('./reportCustomSections');

// `written` is also true when the filter removed content: nothing may then be generated in its place.
function narrativeOf(view) {
  const draft = brouillonDepuisEtat(view.ydoc);
  const text = narratifRedige(draft, SECTIONS_NARRATIF);
  return {
    draft,
    text,
    written: text !== null || view.restricted,
    origin: origineDuNarratif({ fourni: Boolean(text), assiste: draft.iaUtilisee }),
    model: typeof draft.modeleIa === 'string' ? draft.modeleIa : null,
    aiStatus: 'skipped',
  };
}

async function generateNarrative(pool, narrative, { caseId, userId, ip, caseData, annexData }) {
  const reportAi = require('./reportAi');
  try {
    const binding = await resolveForCase(pool, { caseId, userId, ip });
    if (binding.local && !reportAi.isAvailable()) throw new Error('OLLAMA_URL absent');
    const context = reportAi.buildContext(caseData, {
      evidence: annexData.evidence,
      iocs: annexData.iocs,
      mitre: annexData.mitre,
      hayabusa: annexData.hayabusa,
      sigma: annexData.sigma,
      yara: annexData.yara,
      triage: annexData.triage,
      bookmarks: annexData.bookmarks,
      pins: annexData.pins,
      notes: annexData.notes,
      carnet: await notebookDocs.lire(pool, caseId).then((r) => r.content || '').catch(() => ''),
    });
    const localModel = binding.local
      ? await require('./aiService').resolveModel(pool, binding).catch(() => undefined)
      : undefined;
    const text = await reportAi.generateNarrative(context, localModel, binding);
    logger.info('[report] AI narrative generated via case provider');
    return {
      ...narrative,
      text,
      origin: origineDuNarratif({ genere: Boolean(text) }),
      model: (binding.local ? localModel : binding.defaultModel) || null,
      aiStatus: 'ok',
    };
  } catch (err) {
    logger.warn('[report] AI narrative generation failed, continuing without AI');
    return { ...narrative, aiStatus: toPublicAiError(err).body.code === 'AI_PROVIDER_FORBIDDEN' ? 'forbidden' : 'error' };
  }
}

// The frozen version wins over what was read before it, except over a text generated for an empty draft.
function narrativeOfVersion(view, before) {
  const frozen = narrativeOf(view);
  if (frozen.written) return { ...frozen, model: frozen.text ? frozen.model : null, aiStatus: before.aiStatus };
  if (!before.written) return { ...before, draft: frozen.draft };
  return { ...frozen, model: null, aiStatus: before.aiStatus };
}

function narrativeBlocks(narrative, hiddenSections) {
  const blocks = {};
  for (const key of SECTIONS_NARRATIF) {
    const generated = typeof narrative.text?.[key] === 'string' ? narrative.text[key] : '';
    if (narrative.written) blocks[key] = narrative.draft.blocs[key] || [];
    else blocks[key] = generated.trim() ? texteVersBlocs(generated, { newLinks: true }) : [];
  }
  for (const key of EXTRA_KEYS) if (narrative.draft.blocs[key]) blocks[key] = narrative.draft.blocs[key];
  blocks.analyst_note = narrative.draft.blocs.analyst_note || [];
  for (const key of hiddenSections) if (key in blocks) blocks[key] = [];
  return blocks;
}

module.exports = { narrativeOf, generateNarrative, narrativeOfVersion, narrativeBlocks };
