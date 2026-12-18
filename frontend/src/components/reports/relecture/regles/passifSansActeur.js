import {
  MOTS_NON_PARTICIPES_FR, MOTS_NON_PARTICIPES_EN, PARTICIPES_IRREGULIERS_FR, PARTICIPES_IRREGULIERS_EN,
} from '../lexiques';
import { CLE_MESSAGE, correspondances, motif, phraseContenant } from '../outils';

const ADV_FR = '(?:\\s+(?:pas|jamais|plus|bien|déjà|également|aussi|ensuite|alors|toujours|probablement|finalement|ultérieurement|simplement|donc|encore|manuellement|automatiquement|totalement|partiellement))*';
const IRREGULIERS_FR = `(?:${PARTICIPES_IRREGULIERS_FR.join('|')})(?:e|s|es)?`;
const PARTICIPE_FR = new RegExp(`^(?:\\p{L}{2,}(?:é|ée|és|ées|i|ie|is|ies|u|ue|us|ues)|${IRREGULIERS_FR})$`, 'iu');
const AUX_FR = 'a|ont|avait|avaient|aura|auront|aurait|auraient|ait|aient|eut|eurent';

const PASSIF_FR = new RegExp(
  `(?<![\\p{L}\\p{N}_])(?:(?:${AUX_FR})${ADV_FR}\\s+été|fut|furent)\\s+(\\p{L}+)(?![\\p{L}\\p{N}_])`,
  'giu',
);
const AGENT_FR = new RegExp(
  `(?<![\\p{L}\\p{N}_])par(?![\\p{L}\\p{N}_])(?!${motif(' (?:exemple|défaut|ailleurs|conséquent|la suite|rapport|contre|ici|là|ordre|moins|contraste|erreur|hasard|mégarde|cas|moments?|endroits?)')}(?![\\p{L}\\p{N}_]))`,
  'iu',
);

const ADV_EN = '(?:\\s+(?:not|never|also|then|later|already|subsequently|first|finally|likely|\\p{L}+ly))*';
const PASSIF_EN = new RegExp(
  `(?<![\\p{L}\\p{N}_])(?:was|were|is|are|been|being)${ADV_EN}\\s+(\\p{L}+)(?![\\p{L}\\p{N}_])`,
  'giu',
);
const AGENT_EN = /(?<![\p{L}\p{N}_])by(?![\p{L}\p{N}_])(?!\s+(?:default|design|hand|itself|using|means|the way|mistake|accident|chance|the end|then|now|midnight|noon|\d|\p{L}+ing(?![\p{L}\p{N}_])))/iu;

const estParticipeFr = (mot) => PARTICIPE_FR.test(mot) && !MOTS_NON_PARTICIPES_FR.has(mot.toLowerCase());

function estParticipeEn(mot) {
  const m = mot.toLowerCase();
  if (MOTS_NON_PARTICIPES_EN.has(m)) return false;
  if (PARTICIPES_IRREGULIERS_EN.has(m)) return true;
  return m.length >= 5 && m.endsWith('ed');
}

const PAR_LANGUE = {
  fr: { re: PASSIF_FR, participe: estParticipeFr, agent: AGENT_FR },
  en: { re: PASSIF_EN, participe: estParticipeEn, agent: AGENT_EN },
};

export const passifSansActeur = {
  id: 'passif_sans_acteur',
  langues: ['fr', 'en'],
  verifier(contexte) {
    const cfg = PAR_LANGUE[contexte.langue];
    if (!cfg) return [];
    return correspondances(cfg.re, contexte.texte).flatMap((m) => {
      if (!cfg.participe(m[1])) return [];
      const phrase = phraseContenant(contexte, m.index);
      if (phrase && cfg.agent.test(phrase.texte)) return [];
      return [{
        debut: m.index,
        fin: m.index + m[0].length,
        message: { cle: CLE_MESSAGE('passif_sans_acteur'), params: { expression: m[0] } },
      }];
    });
  },
};
