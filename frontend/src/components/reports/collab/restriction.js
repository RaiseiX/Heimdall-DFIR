export const AUDIENCES = ['executive', 'technical', 'legal'];
export const TLP_LEVELS = ['clear', 'green', 'amber', 'amber_strict', 'red'];
export const TLP_LABELS = { clear: 'TLP:CLEAR', green: 'TLP:GREEN', amber: 'TLP:AMBER', amber_strict: 'TLP:AMBER+STRICT', red: 'TLP:RED' };

export const isTlpLevel = (value) => TLP_LEVELS.includes(value);
export const audienceMetaKey = (key) => `audiences:${key}`;

export function parseAudiences(value) {
  if (typeof value !== 'string') return [...AUDIENCES];
  const chosen = value.split('+');
  return AUDIENCES.filter((a) => chosen.includes(a));
}

// The server accepts a single spelling: fixed order, and "all audiences" as an absent value.
export function serializeAudiences(list) {
  const chosen = AUDIENCES.filter((a) => (list || []).includes(a));
  return chosen.length === 0 || chosen.length === AUDIENCES.length ? null : chosen.join('+');
}

export function combineRestrictions(a, b) {
  const audiences = parseAudiences(a.audiences).filter((x) => parseAudiences(b.audiences).includes(x));
  const rank = Math.max(TLP_LEVELS.indexOf(a.tlp), TLP_LEVELS.indexOf(b.tlp));
  return { empty: audiences.length === 0, audiences: serializeAudiences(audiences), tlp: rank < 0 ? null : TLP_LEVELS[rank] };
}

export function covers(target, source) {
  if (!target) return false;
  const allowed = parseAudiences(source.audiences);
  return parseAudiences(target.audiences).every((a) => allowed.includes(a))
    && (!source.tlp || TLP_LEVELS.indexOf(target.tlp) >= TLP_LEVELS.indexOf(source.tlp));
}

export function restrictionLabel(t, attrs) {
  const parts = [];
  if (attrs.audiences) parts.push(parseAudiences(attrs.audiences).map((a) => t(`casedetail.redaction.restriction.audience_${a}`)).join(', '));
  if (attrs.tlp) parts.push(TLP_LABELS[attrs.tlp] || String(attrs.tlp));
  return parts.join(' · ') || t('casedetail.redaction.restriction.all_audiences');
}
