const CONTROLES = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f]|[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g;

const CARACTERES_PIEGES = /[\u202A-\u202E\u2066-\u2069\u200B\u2060-\u2064\u206A-\u206F\uFEFF\u2028\u2029\u034F\u115F\u1160\u17B4\u17B5\u180E\u3164\uFFA0\uFFF9-\uFFFC\u{E0000}-\u{E007F}]/gu;

const codePoint = (c) => `[U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}]`;

function nettoyerTexteUnicode(t) {
  return String(t == null ? '' : t)
    .replace(/\t/g, '  ')
    .replace(CONTROLES, '?')
    .replace(CARACTERES_PIEGES, codePoint);
}

module.exports = { nettoyerTexteUnicode, CARACTERES_PIEGES, CONTROLES };
