export const TITLE_MAX = 120;

// Same rule as the server, which refuses a title holding any of these characters.
const FORBIDDEN = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\u034f\u115f\u1160\u17b4\u17b5\u180e\u2065\u3164\uffa0]/gu;

export const stripForbidden = (value) => String(value ?? '').replace(FORBIDDEN, '');

export function cleanTitle(value) {
  const text = String(value ?? '').replace(/\s+/g, ' ').replace(FORBIDDEN, '').trim();
  return Array.from(text).slice(0, TITLE_MAX).join('').trim();
}
