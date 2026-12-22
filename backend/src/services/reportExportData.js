'use strict';
const { latestIntegrityChecks, integrityLabel } = require('./reportIntegrity');
const { HAYABUSA_REPORT_FILTER_SQL, HAYABUSA_REPORT_ORDER_SQL, hayabusaReportRow } = require('./hayabusaSeverity');
const logger = require('../config/logger').default;

// Case data printed in the appendices and data sections; the document filter does not apply to it.
async function loadAnnexData(pool, caseId) {
  const evidenceResult = await pool.query('SELECT * FROM evidence WHERE case_id = $1 ORDER BY created_at', [caseId]);
  let integrityChecks = new Map();
  try {
    integrityChecks = await latestIntegrityChecks(pool, evidenceResult.rows.map(e => e.id));
  } catch (integrityErr) {
    logger.warn('[report] integrity checks unavailable, continuing without:', integrityErr.message);
  }
  for (const e of evidenceResult.rows) {
    e.integrity = integrityLabel(e, integrityChecks.get(String(e.id)));
  }

  // Analyst-flagged events only (bookmarks + pins + noted rows)
  const bookmarkFlagResult = await pool.query(`
    SELECT b.id,
           b.artifact_ref,
           b.event_timestamp AS event_time,
           NULL              AS source,
           b.title,
           b.description,
           b.mitre_tactic,
           b.mitre_technique,
           b.color,
           b.significance,
           b.confidence,
           b.links_to,
           u.full_name AS author,
           'bookmark' AS flag_type
    FROM timeline_bookmarks b
    LEFT JOIN users u ON u.id = b.author_id
    WHERE b.case_id = $1
    ORDER BY b.event_timestamp NULLS LAST
  `, [caseId]).catch(() => ({ rows: [] }));

  const pinFlagResult = await pool.query(`
    SELECT p.event_ts   AS event_time,
           p.artifact_type AS source,
           p.description   AS title,
           p.note          AS description,
           p.source        AS host_info,
           u.full_name     AS author,
           'pin' AS flag_type
    FROM timeline_pins p
    LEFT JOIN users u ON u.id = p.author_id
    WHERE p.case_id = $1
    ORDER BY p.event_ts NULLS LAST
  `, [caseId]).catch(() => ({ rows: [] }));

  const notesFlagResult = await pool.query(`
    SELECT n.artifact_ref,
           n.note,
           n.created_at,
           u.full_name AS author
    FROM artifact_notes n
    LEFT JOIN users u ON u.id = n.author_id
    WHERE n.case_id = $1
    ORDER BY n.created_at
  `, [caseId]).catch(() => ({ rows: [] }));

  const stepsResult = await pool.query(
    'SELECT phase, title, status, position FROM investigation_steps WHERE case_id = $1 ORDER BY phase, position, created_at',
    [caseId]
  ).catch(() => ({ rows: [] }));

  const dfiqResult = await pool.query(
    `SELECT s.title AS scenario_title,
            q.text AS question_text,
            a.status,
            a.note,
            q.position AS question_position,
            tb.title AS evidence_title
       FROM case_dfiq cd
       JOIN dfiq_scenarios s ON s.id = cd.scenario_id
       JOIN dfiq_questions q ON q.scenario_id = cd.scenario_id
       JOIN case_dfiq_answers a ON a.case_dfiq_id = cd.id AND a.question_id = q.id AND a.status = 'answered'
       LEFT JOIN case_dfiq_evidence e ON e.case_dfiq_answer_id = a.id
       LEFT JOIN timeline_bookmarks tb ON tb.id = e.bookmark_id
      WHERE cd.case_id = $1
      ORDER BY s.title, q.position`,
    [caseId]
  ).catch(() => ({ rows: [] }));

  const iocResult = await pool.query('SELECT * FROM iocs WHERE case_id = $1 ORDER BY severity DESC', [caseId]);
  const networkResult = await pool.query('SELECT * FROM network_connections WHERE case_id = $1', [caseId]);
  const mitreResult = await pool.query(
    'SELECT * FROM case_mitre_techniques WHERE case_id = $1 ORDER BY tactic, technique_id',
    [caseId]
  ).catch(() => ({ rows: [] }));

  const [yaraResult, correlResult, triageResult, hayabusaResult, sigmaResult] = await Promise.all([
    pool.query(
      `SELECT y.rule_name, y.scanned_at, e.name as evidence_name,
              jsonb_array_length(y.matched_strings) as match_count
       FROM yara_scan_results y
       LEFT JOIN evidence e ON e.id = y.evidence_id
       WHERE y.case_id = $1 ORDER BY y.scanned_at DESC LIMIT 200`,
      [caseId]
    ).catch(() => ({ rows: [] })),
    pool.query(
      `SELECT ioc_value, ioc_type, indicator_name, source_name, matched_at
       FROM threat_correlations WHERE case_id = $1 ORDER BY matched_at DESC LIMIT 200`,
      [caseId]
    ).catch(() => ({ rows: [] })),
    pool.query(
      `SELECT hostname, score, risk_level, event_count, computed_at
       FROM triage_scores WHERE case_id = $1 ORDER BY score DESC LIMIT 50`,
      [caseId]
    ).catch(() => ({ rows: [] })),

    pool.query(
      `SELECT id::text AS id, timestamp, description, raw, raw->>'mitre_tactics' AS tactics, host_name
       FROM collection_timeline
       WHERE case_id = $1 AND artifact_type = 'hayabusa'
         AND (${HAYABUSA_REPORT_FILTER_SQL})
       ORDER BY ${HAYABUSA_REPORT_ORDER_SQL}, timestamp
       LIMIT 200`,
      [caseId]
    ).catch(() => ({ rows: [] })),

    pool.query(
      `SELECT sr.rule_name, sr.matched_at, sr.match_count, sr.sample_events,
              s.description AS rule_description, s.severity
       FROM sigma_hunt_results sr LEFT JOIN sigma_rules s ON s.id = sr.rule_id
       WHERE sr.case_id = $1
       ORDER BY sr.matched_at DESC LIMIT 100`,
      [caseId]
    ).catch(() => ({ rows: [] })),
  ]);

  const hayabusaRows = hayabusaResult.rows.map((r) => ({
    ...hayabusaReportRow(r), id: r.id, timestamp: r.timestamp, host_name: r.host_name, tactics: r.tactics,
  }));

  return {
    evidence: evidenceResult.rows,
    iocs: iocResult.rows,
    network: networkResult.rows,
    mitre: mitreResult.rows,
    triage: triageResult.rows,
    yara: yaraResult.rows,
    correl: correlResult.rows,
    hayabusa: hayabusaRows,
    sigma: sigmaResult.rows,
    bookmarks: bookmarkFlagResult.rows,
    pins: pinFlagResult.rows,
    notes: notesFlagResult.rows,
    steps: stepsResult.rows,
    dfiqRows: dfiqResult.rows,
  };
}

module.exports = { loadAnnexData };
