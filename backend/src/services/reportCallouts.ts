// Kept free of imports from the section modules to avoid a cycle with the rich text reader.
export const CALLOUT_NODE = 'callout';
export const CALLOUT_TONES = ['neutral', 'accent', 'red', 'orange', 'green'] as const;
export type CalloutTone = typeof CALLOUT_TONES[number];
export const CALLOUTS_MAX = 100;

export const LABEL_MAX = 120;
// Must match what the editor strips: characters that can hide or reorder a printed label.
const FORBIDDEN_LABEL_RE = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\u034f\u115f\u1160\u17b4\u17b5\u180e\u2065\u3164\uffa0]/u;
const FORBIDDEN_LABEL_ALL_RE = new RegExp(FORBIDDEN_LABEL_RE.source, 'gu');

export const isValidLabel = (value: unknown): value is string =>
  typeof value === 'string' && value.length <= LABEL_MAX * 2 && Array.from(value).length <= LABEL_MAX && !FORBIDDEN_LABEL_RE.test(value);

export const cleanLabel = (value: unknown): string =>
  (typeof value === 'string' ? Array.from(value.replace(FORBIDDEN_LABEL_ALL_RE, '')).slice(0, LABEL_MAX).join('') : '');

export const isCalloutTone = (value: unknown): value is CalloutTone => (CALLOUT_TONES as readonly unknown[]).includes(value);
