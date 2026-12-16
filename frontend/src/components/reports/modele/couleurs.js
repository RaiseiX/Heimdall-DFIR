const RE_HEX = /^#[0-9a-f]{6}$/i;

export function hexValide(v) {
  return typeof v === 'string' && RE_HEX.test(v) ? v.toLowerCase() : null;
}

const versRgb = (hex) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255);

export function versHsl(hex) {
  const [r, g, b] = versRgb(hex);
  const max = Math.max(r, g, b);
  const min = Math.min(r, g, b);
  const l = (max + min) / 2;
  const d = max - min;
  if (!d) return [0, 0, l];
  const s = d / (1 - Math.abs(2 * l - 1));
  let h;
  if (max === r) h = ((g - b) / d) % 6;
  else if (max === g) h = (b - r) / d + 2;
  else h = (r - g) / d + 4;
  return [(h * 60 + 360) % 360, s, l];
}

export function depuisHsl(h, s, l) {
  const t = ((h % 360) + 360) % 360;
  const c = (1 - Math.abs(2 * l - 1)) * s;
  const x = c * (1 - Math.abs(((t / 60) % 2) - 1));
  const m = l - c / 2;
  const [r, g, b] = t < 60 ? [c, x, 0] : t < 120 ? [x, c, 0] : t < 180 ? [0, c, x] : t < 240 ? [0, x, c] : t < 300 ? [x, 0, c] : [c, 0, x];
  return `#${[r, g, b].map((v) => Math.round((v + m) * 255).toString(16).padStart(2, '0')).join('')}`;
}

function luminance(hex) {
  const [r, g, b] = versRgb(hex).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

export const contrasteBlanc = (hex) => 1.05 / (luminance(hex) + 0.05);

export const lisibleSurBlanc = (hex) => contrasteBlanc(hex) >= 4.5;

export function palettes(base) {
  const hex = hexValide(base);
  if (!hex) return [];
  const [h, s, l] = versHsl(hex);
  return [
    { cle: 'nuances', couleurs: [0.92, 0.8, 0.65, 0.5, 0.31, 0.22, 0.14].map((x) => depuisHsl(h, s, x)) },
    { cle: 'analogues', couleurs: [-40, -20, 0, 20, 40].map((d) => (d === 0 ? hex : depuisHsl(h + d, s, l))) },
    { cle: 'complementaire', couleurs: [hex, depuisHsl(h, s, 0.85), depuisHsl(h + 180, s, 0.85), depuisHsl(h + 180, s, l)] },
    { cle: 'triade', couleurs: [hex, depuisHsl(h + 120, s, l), depuisHsl(h + 240, s, l)] },
  ];
}
