const { auditCritical } = require('../middleware/auth');
const logger = require('../config/logger').default;

const AGE_MINUTES = 10;
const LOT_MAX = 50;
const INTERVALLE_DOSSIER_MS = 5 * 60 * 1000;
const derniers = new Map();

async function reconcilierExportsOrphelins(pool, { caseId = null } = {}) {
  const params = [AGE_MINUTES, LOT_MAX];
  let filtre = '';
  if (caseId) {
    params.push(caseId);
    filtre = 'AND v.case_id = $3';
  }
  const { rows } = await pool.query(
    `SELECT v.id, v.case_id, v.created_by, v.numero, v.content_hash, v.created_at
     FROM report_versions v
     WHERE v.nature = 'export'
       AND v.created_at < now() - ($1::int * interval '1 minute')
       ${filtre}
       AND NOT EXISTS (SELECT 1 FROM reports r WHERE r.report_version_id = v.id)
       AND NOT EXISTS (
         SELECT 1 FROM audit_log a
         WHERE a.entity_id = v.id AND a.action IN ('report_export_orphan', 'report_export_failed')
       )
     ORDER BY v.created_at LIMIT $2`,
    params,
  );
  let traites = 0;
  for (const v of rows) {
    try {
      await auditCritical(pool, null, 'report_export_orphan', 'report_version', v.id, {
        case_id: v.case_id,
        version_id: v.id,
        version_numero: v.numero,
        content_hash: v.content_hash,
        version_created_at: new Date(v.created_at).toISOString(),
        created_by: v.created_by,
      }, null);
      traites += 1;
    } catch (err) {
      logger.error('[reportExport] audit report_export_orphan en echec', { versionId: v.id, err: err && err.message });
    }
  }
  return traites;
}

function reconcilierParDossier(pool, caseId) {
  const maintenant = Date.now();
  if (maintenant - (derniers.get(caseId) ?? 0) < INTERVALLE_DOSSIER_MS) return Promise.resolve(0);
  derniers.set(caseId, maintenant);
  return reconcilierExportsOrphelins(pool, { caseId }).catch((err) => {
    logger.error('[reportExport] reconciliation en echec', { caseId, err: err && err.message });
    return 0;
  });
}

module.exports = { reconcilierExportsOrphelins, reconcilierParDossier };
