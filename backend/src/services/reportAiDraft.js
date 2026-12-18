const reportDocs = require('./reportDocRegistry');
const notebookDocs = require('./notebookDocs');
const { resolveForCase } = require('./aiProviders/resolver');
const {
  HAYABUSA_REPORT_FILTER_SQL, hayabusaReportRow,
} = require('./hayabusaSeverity');

class ErreurNarratif extends Error {
  constructor(type, cause) {
    super(type);
    this.type = type;
    this.cause = cause;
  }
}

const lireCarnet = (pool, caseId) => notebookDocs.lire(pool, caseId).then((r) => r.content || '').catch(() => '');

async function produireNarratif(pool, { caseId, userId, ip, notes, plan }) {
  const reportAi = require('./reportAi');
  const caseResult = await pool.query(
    'SELECT c.*, u.full_name as investigator_name FROM cases c LEFT JOIN users u ON c.investigator_id = u.id WHERE c.id = $1', [caseId]);
  if (caseResult.rows.length === 0) throw new ErreurNarratif('cas_introuvable');
  const caseData = caseResult.rows[0];

  let binding;
  try {
    binding = await resolveForCase(pool, { caseId, userId, ip });
  } catch (err) {
    throw new ErreurNarratif('fournisseur', err);
  }
  if (binding.local && !reportAi.isAvailable()) throw new ErreurNarratif('ia_indisponible');

  const [evi, iocs, mitre, hay, sig, yar, tri, bms, pins, anotes, carnet] = await Promise.all([
    pool.query('SELECT id, is_highlighted FROM evidence WHERE case_id=$1', [caseId]).catch(() => ({ rows: [] })),
    pool.query('SELECT value, is_malicious FROM iocs WHERE case_id=$1', [caseId]).catch(() => ({ rows: [] })),
    pool.query('SELECT technique_id, tactic FROM case_mitre_techniques WHERE case_id=$1', [caseId]).catch(() => ({ rows: [] })),
    pool.query(`SELECT description, raw FROM collection_timeline WHERE case_id=$1 AND artifact_type='hayabusa' AND (${HAYABUSA_REPORT_FILTER_SQL}) LIMIT 50`, [caseId]).catch(() => ({ rows: [] })),
    pool.query(`SELECT sr.rule_name, s.severity FROM sigma_hunt_results sr LEFT JOIN sigma_rules s ON s.id=sr.rule_id WHERE sr.case_id=$1 LIMIT 30`, [caseId]).catch(() => ({ rows: [] })),
    pool.query('SELECT rule_name FROM yara_scan_results WHERE case_id=$1 LIMIT 30', [caseId]).catch(() => ({ rows: [] })),
    pool.query('SELECT hostname, risk_level, score FROM triage_scores WHERE case_id=$1 ORDER BY score DESC LIMIT 10', [caseId]).catch(() => ({ rows: [] })),
    pool.query('SELECT title, description, mitre_technique, mitre_tactic FROM timeline_bookmarks WHERE case_id=$1 ORDER BY event_timestamp NULLS LAST LIMIT 25', [caseId]).catch(() => ({ rows: [] })),
    pool.query('SELECT description AS title, note AS description FROM timeline_pins WHERE case_id=$1 LIMIT 20', [caseId]).catch(() => ({ rows: [] })),
    pool.query('SELECT note FROM artifact_notes WHERE case_id=$1 ORDER BY created_at LIMIT 25', [caseId]).catch(() => ({ rows: [] })),
    lireCarnet(pool, caseId),
  ]);
  const analystNote = typeof notes === 'string'
    ? notes
    : (await reportDocs.lireBrouillon(pool, caseId)).texte.analyst_note;
  const ctx = reportAi.buildContext(caseData, {
    evidence: evi.rows, iocs: iocs.rows, mitre: mitre.rows, hayabusa: hay.rows.map(hayabusaReportRow),
    sigma: sig.rows, yara: yar.rows, triage: tri.rows,
    bookmarks: bms.rows, pins: pins.rows, notes: anotes.rows,
    analystNote,
    carnet,
  });
  let narrative;
  let modele = null;
  try {
    const resolvedModel = binding.local
      ? await require('./aiService').resolveModel(pool, binding).catch(() => undefined)
      : undefined;
    modele = (binding.local ? resolvedModel : binding.defaultModel) || null;
    narrative = await reportAi.generateNarrative(ctx, resolvedModel, binding, plan);
  } catch (err) {
    if (err && err.publique) throw err;
    throw new ErreurNarratif('fournisseur', err);
  }
  return { narrative, modele };
}

module.exports = { produireNarratif, ErreurNarratif };
