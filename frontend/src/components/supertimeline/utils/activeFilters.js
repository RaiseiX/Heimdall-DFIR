const TEXT_FILTERS = [
  ['search', 'search', 'searchOp'],
  ['host', 'hostFilter', 'hostFilterOp'],
  ['user', 'userFilter', 'userFilterOp'],
  ['tool', 'toolFilter', 'toolFilterOp'],
  ['provider', 'providerFilter', 'providerFilterOp'],
  ['sha1', 'sha1Filter', 'sha1FilterOp'],
  ['ext', 'extFilter', 'extFilterOp'],
  ['artifactName', 'artifactNameFilter', 'artifactNameFilterOp'],
];

const PLAIN_FILTERS = [
  ['eventId', 'eventIdFilter'],
  ['tag', 'tagFilter'],
  ['startTime', 'startTime'],
  ['endTime', 'endTime'],
  ['detSeverity', 'detSeverity'],
  ['huntId', 'huntId'],
  ['resultId', 'resultId'],
];

const ORDER = [
  'search', 'host', 'user', 'tool', 'provider', 'sha1', 'artifactName',
  'eventId', 'ext', 'tag', 'startTime', 'endTime', 'artifactTypes', 'hitsOnly',
  'detSeverity', 'nature', 'huntId', 'resultId', 'evidence',
];

export const isEmptyOp = op => op === 'empty' || op === 'not_empty';

const DEFAULT_OPS = { providerFilterOp: 'equals', sha1FilterOp: 'equals' };
const defaultOpFor = opKey => DEFAULT_OPS[opKey] || 'contains';

const TOKENS = {
  host: 'host:', user: 'user:', tool: 'tool:', provider: 'provider:', sha1: 'sha1:',
  ext: 'ext:', eventId: 'eid:', tag: 'tag:', startTime: 'after:', endTime: 'before:',
  detSeverity: 'sev:',
};

export function activeFilters(s) {
  if (!s) return [];
  const found = new Map();
  for (const [key, valueKey, opKey] of TEXT_FILTERS) {
    const value = s[valueKey];
    const op = s[opKey];
    if (value || isEmptyOp(op)) {
      const entry = { key, value: value || '' };
      if (op && op !== defaultOpFor(opKey)) entry.op = op;
      found.set(key, entry);
    }
  }
  for (const [key, valueKey] of PLAIN_FILTERS) {
    if (s[valueKey]) found.set(key, { key, value: s[valueKey] });
  }
  if (Array.isArray(s.artifactTypes) && s.artifactTypes.length > 0) {
    found.set('artifactTypes', { key: 'artifactTypes', value: s.artifactTypes.join(', ') });
  }
  if (s.hitsOnly) found.set('hitsOnly', { key: 'hitsOnly', value: true });
  if (s.nature === 'dated' || s.nature === 'undated') {
    found.set('nature', { key: 'nature', value: s.nature });
  }
  const evidence = Array.isArray(s.evidenceIds) && s.evidenceIds.length > 0
    ? s.evidenceIds.join(', ')
    : s.evidenceId || '';
  if (evidence) found.set('evidence', { key: 'evidence', value: evidence });
  return ORDER.filter(k => found.has(k)).map(k => found.get(k));
}

export function describeFilter(f, t) {
  const op = f.op ? t(`timeline.ops.${f.op}`) : '';
  if (f.key === 'hitsOnly') return t('timeline.filter_names.hitsOnly');
  if (TOKENS[f.key]) {
    const base = f.value ? `${TOKENS[f.key]}${f.value}` : TOKENS[f.key].slice(0, -1);
    return op ? `${base} (${op})` : base;
  }
  if (f.key === 'search') {
    const base = f.value || '';
    return op ? `${base} (${op})`.trim() : base;
  }
  const name = t(`timeline.filter_names.${f.key}`);
  let value = f.value;
  if (f.key === 'nature') value = t(`timeline.nature_${f.value}`);
  if (f.key === 'artifactTypes' && f.value === '__NONE__') value = t('timeline.type_none');
  const base = value ? `${name} : ${value}` : name;
  return op ? `${base} (${op})` : base;
}
