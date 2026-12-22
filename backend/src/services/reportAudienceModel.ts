export const AUDIENCES = ['executive', 'technical', 'legal'] as const;
export type Audience = (typeof AUDIENCES)[number];

export const TLP_LEVELS = ['clear', 'green', 'amber', 'amber_strict', 'red'] as const;
export type TlpLevel = (typeof TLP_LEVELS)[number];

export interface ExportTarget { audience: Audience | null; tlp: TlpLevel | null }

export const PASSAGE_NODE = 'restrictedPassage';
export const REMOVED_PASSAGE_NODE = 'removedPassage';
export const TLP_META_KEY = 'tlp';
export const audienceMetaKey = (section: string): string => `audiences:${section}`;

// Each restriction has a single valid spelling, so equivalent documents always hash the same. No key means every audience.
const AUDIENCE_LISTS: ReadonlySet<string> = new Set([
  'executive', 'technical', 'legal', 'executive+technical', 'executive+legal', 'technical+legal',
]);

export const isValidAudienceList = (v: unknown): v is string => typeof v === 'string' && AUDIENCE_LISTS.has(v);

export const isAudience = (v: unknown): v is Audience => (AUDIENCES as readonly unknown[]).includes(v);

export const isTlpLevel = (v: unknown): v is TlpLevel => (TLP_LEVELS as readonly unknown[]).includes(v);

export function arePassageAttributesValid(attrs: Record<string, unknown>): boolean {
  const keys = Object.keys(attrs);
  return keys.length > 0 && keys.every((k) => (k === 'audiences' && isValidAudienceList(attrs[k])) || (k === 'tlp' && isTlpLevel(attrs[k])));
}

export function isValidExportTarget(target: unknown): target is ExportTarget {
  if (target === null || typeof target !== 'object') return false;
  const t = target as { audience?: unknown; tlp?: unknown };
  return (t.audience === null || isAudience(t.audience)) && (t.tlp === null || isTlpLevel(t.tlp));
}

export function isAudienceAllowed(audiences: unknown, target: Audience | null): boolean {
  if (audiences === undefined) return true;
  if (!isValidAudienceList(audiences)) return false;
  return target === null || audiences.split('+').includes(target);
}

export function isTlpAllowed(tlp: unknown, ceiling: TlpLevel | null): boolean {
  if (tlp === undefined) return true;
  return isTlpLevel(tlp) && ceiling !== null && TLP_LEVELS.indexOf(tlp) <= TLP_LEVELS.indexOf(ceiling);
}
