export const CLE_MESSAGE = (id) => `casedetail.redaction.relecture.msg_${id}`;

const DEBUT_MOT = '(?<![\\p{L}\\p{N}_])';
const FIN_MOT = '(?![\\p{L}\\p{N}_])';

export const motif = (source) => source.replace(/ /g, '\\s+').replace(/'/g, "['’]");

export function compiler(sources) {
  return new RegExp(`${DEBUT_MOT}(?:${sources.map(motif).join('|')})${FIN_MOT}`, 'giu');
}

export function correspondances(re, texte) {
  const trouvees = [];
  re.lastIndex = 0;
  let m = re.exec(texte);
  while (m) {
    trouvees.push(m);
    if (m[0].length === 0) re.lastIndex += 1;
    m = re.exec(texte);
  }
  return trouvees;
}

export function phraseContenant(contexte, index) {
  return contexte.phrases.find((p) => index >= p.debut && index < p.fin) || null;
}

export function regleParExpressions(id, langues, lexique) {
  const regexes = {};
  langues.forEach((langue) => { regexes[langue] = compiler(lexique[langue]); });
  return {
    id,
    langues,
    verifier(contexte) {
      const re = regexes[contexte.langue];
      if (!re) return [];
      return correspondances(re, contexte.texte).map((m) => ({
        debut: m.index,
        fin: m.index + m[0].length,
        message: { cle: CLE_MESSAGE(id), params: { expression: m[0] } },
      }));
    },
  };
}
