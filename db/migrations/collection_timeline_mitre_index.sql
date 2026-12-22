CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ct_case_mitre
    ON collection_timeline (case_id, mitre_technique_id, artifact_type)
 WHERE mitre_technique_id IS NOT NULL;
