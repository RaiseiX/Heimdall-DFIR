import { phraseContenant } from './outils';
import { natureValide } from '../collab/natureParagraphe';

const SUBSTITUT = '';
const ABREVIATIONS = new Set(['ex', 'cf', 'env', 'vs', 'fig', 'nb', 'no', 'dr', 'mr', 'mme', 'st']);
const DECALAGE_OFFSET = 0xcbf29ce484222325n;
const PREMIER_FNV = 0x100000001b3n;
const MASQUE_64 = 0xffffffffffffffffn;

export function fnv1a64(texte) {
  let h = DECALAGE_OFFSET;
  const octets = new TextEncoder().encode(texte);
  for (let i = 0; i < octets.length; i += 1) {
    h ^= BigInt(octets[i]);
    h = (h * PREMIER_FNV) & MASQUE_64;
  }
  return h.toString(16).padStart(16, '0');
}

export function normaliserPassage(texte) {
  return String(texte).normalize('NFC').toLowerCase().replace(/\s+/g, ' ').trim();
}

export function empreinte(regle, section, passage) {
  return `${regle}:${fnv1a64(`${section}\u0000${normaliserPassage(passage)}`)}`;
}

function decouperPhrases(texte) {
  const phrases = [];
  let debut = 0;
  const pousser = (fin) => {
    const brut = texte.slice(debut, fin);
    const gauche = brut.length - brut.trimStart().length;
    const propre = brut.trim();
    if (propre) phrases.push({ texte: propre, debut: debut + gauche, fin: debut + gauche + propre.length });
  };
  const re = /[.!?…]+["»”')\]]*(?=\s)|\n/g;
  let m = re.exec(texte);
  while (m) {
    const fin = m.index + m[0].length;
    if (m[0] === '\n') {
      pousser(m.index);
      debut = fin;
    } else {
      const avant = texte.slice(0, m.index).match(/(\p{L}+)$/u);
      const abreviation = Boolean(avant) && ABREVIATIONS.has(avant[1].toLowerCase()) && m[0] === '.';
      const suivant = texte.slice(fin).match(/^\s+(\S)/);
      const nouvelle = !suivant || /[\p{Lu}\p{N}«"“(\-–—]/u.test(suivant[1]);
      if (!abreviation && nouvelle) {
        pousser(fin);
        debut = fin;
      }
    }
    m = re.exec(texte);
  }
  pousser(texte.length);
  return phrases;
}

function construire({ section, langue, texte, pos, avant, paragraphes }) {
  return { section, langue, texte, pos, avant: avant || '', phrases: decouperPhrases(texte), paragraphes: paragraphes || [] };
}

export function contexteDepuisTexte({ section, langue, texte, avant = '' }) {
  const pos = Array.from({ length: texte.length + 1 }, (_, i) => i);
  return construire({ section, langue, texte, pos, avant });
}

export function contexteDepuisDoc(doc, { section, langue, avant = '' }) {
  let texte = '';
  const pos = [];
  const paragraphes = [];
  const ajouter = (morceau, depart) => {
    for (let i = 0; i < morceau.length; i += 1) pos.push(depart + i);
    texte += morceau;
  };
  doc.descendants((noeud, position) => {
    if (noeud.type.name === 'codeBlock') return false;
    if (!noeud.isTextblock) return true;
    if (texte) ajouter('\n', position);
    const debutParagraphe = texte.length;
    noeud.forEach((enfant, decalage) => {
      const depart = position + 1 + decalage;
      if (enfant.isText) {
        const code = enfant.marks.some((mk) => mk.type.name === 'code');
        ajouter(code ? SUBSTITUT.repeat(enfant.text.length) : enfant.text, depart);
      } else if (enfant.type.name === 'hardBreak') {
        ajouter('\n', depart);
      } else {
        ajouter(SUBSTITUT, depart);
      }
    });
    const nature = noeud.type.name === 'paragraph' ? natureValide(noeud.attrs.nature) : null;
    if (nature) paragraphes.push({ debut: debutParagraphe, fin: texte.length, nature });
    return false;
  });
  pos.push(pos.length ? pos[pos.length - 1] + 1 : 0);
  return construire({ section, langue, texte, pos, avant, paragraphes });
}

function versContexte(entree, avant) {
  if (entree && Array.isArray(entree.phrases) && Array.isArray(entree.pos)) return avant && !entree.avant ? { ...entree, avant } : entree;
  return contexteDepuisTexte({ ...entree, avant: entree.avant || avant });
}

function remarquesDe(regles, contexte) {
  const resultat = [];
  const vues = new Set();
  regles.filter((r) => r.langues.includes(contexte.langue)).forEach((regle) => {
    regle.verifier(contexte).forEach((brute) => {
      if (!(brute.fin > brute.debut)) return;
      const extrait = contexte.texte.slice(brute.debut, brute.fin);
      const phrase = phraseContenant(contexte, brute.debut);
      const passage = brute.passage !== undefined ? brute.passage : `${phrase ? phrase.texte : ''}\u0000${extrait}`;
      const id = empreinte(regle.id, contexte.section, passage);
      if (vues.has(id)) return;
      vues.add(id);
      resultat.push({
        regle: regle.id,
        section: contexte.section,
        de: contexte.pos[brute.debut],
        a: contexte.pos[brute.fin - 1] + 1,
        extrait,
        message: brute.message,
        empreinte: id,
      });
    });
  });
  return resultat.sort((x, y) => x.de - y.de);
}

export function analyser(regles, entrees) {
  const resultat = [];
  let cumul = '';
  entrees.forEach((entree) => {
    const contexte = versContexte(entree, cumul);
    resultat.push(...remarquesDe(regles, contexte));
    cumul = `${cumul}\n${contexte.texte}`;
  });
  return resultat;
}

export function analyserTexte(regles, entree) {
  return analyser(regles, [entree]);
}
