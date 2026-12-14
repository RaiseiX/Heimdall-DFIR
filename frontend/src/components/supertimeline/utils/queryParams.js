export function buildQueryParams(s) {
  const p = { page: s.page, limit: s.pageSize, sort_dir: s.sortDir, sort_col: s.sortCol };
  if (s.multiSort.length > 1) p.sort_multi = s.multiSort.map(x => `${x.col}:${x.dir}`).join(',');
  if (s.nature === 'dated' || s.nature === 'undated') p.nature = s.nature;
  if (s.search || s.searchOp === 'empty' || s.searchOp === 'not_empty')
    { p.search = s.search; p.search_op = s.searchOp; }
  if (s.artifactTypes.length)  p.artifact_types = s.artifactTypes.join(',');
  if (s.artifactNameFilter || s.artifactNameFilterOp === 'empty' || s.artifactNameFilterOp === 'not_empty')
    { p.artifact_name = s.artifactNameFilter; p.artifact_name_op = s.artifactNameFilterOp; }
  if (s.startTime)             p.start_time = new Date(s.startTime).toISOString();
  if (s.endTime)               p.end_time   = new Date(s.endTime).toISOString();
  if (s.hostFilter || s.hostFilterOp === 'empty' || s.hostFilterOp === 'not_empty')
    { p.host_name = s.hostFilter; p.host_name_op = s.hostFilterOp; }
  if (s.userFilter || s.userFilterOp === 'empty' || s.userFilterOp === 'not_empty')
    { p.user_name = s.userFilter; p.user_name_op = s.userFilterOp; }
  if (s.toolFilter || s.toolFilterOp === 'empty' || s.toolFilterOp === 'not_empty')
    { p.tool = s.toolFilter; p.tool_op = s.toolFilterOp; }
  if (s.providerFilter || s.providerFilterOp === 'empty' || s.providerFilterOp === 'not_empty')
    { p.provider = s.providerFilter; p.provider_op = s.providerFilterOp; }
  if (s.sha1Filter || s.sha1FilterOp === 'empty' || s.sha1FilterOp === 'not_empty')
    { p.sha1 = s.sha1Filter; p.sha1_op = s.sha1FilterOp; }
  if (s.eventIdFilter)         p.event_id   = s.eventIdFilter;
  if (s.extFilter || s.extFilterOp === 'empty' || s.extFilterOp === 'not_empty')
    { p.ext = s.extFilter; p.ext_op = s.extFilterOp; }
  if (s.tagFilter)             p.tag        = s.tagFilter;
  if (s.evidenceIds.length)    p.evidence_ids = s.evidenceIds.join(',');
  if (s.evidenceId)            p.evidence_id  = s.evidenceId;
  if (s.resultId)              p.result_id    = s.resultId;
  if (s.huntId)                p.hunt_id      = s.huntId;
  if (s.hitsOnly)              p.detections   = 'hits_only';
  if (s.detSeverity)           p.detection_severity = s.detSeverity;
  return p;
}

export function buildExportParams(s) {
  const { page, limit, ...rest } = buildQueryParams(s);
  return rest;
}
