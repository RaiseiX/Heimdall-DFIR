import { phraseContenant } from './outils';
import { natureValide, confianceValide } from '../collab/natureParagraphe';
import { plagesSource } from '../collab/lienSource';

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

function construire({ section, langue, texte, pos, avant, paragraphes, liens }) {
  return { section, langue, texte, pos, avant: avant || '', phrases: decouperPhrases(texte), paragraphes: paragraphes || [], liens: liens || [] };
}

function premierIndexAu(pos, position) {
  let bas = 0;
  let haut = pos.length;
  while (bas < haut) {
    const milieu = (bas + haut) >> 1;
    if (pos[milieu] < position) bas = milieu + 1;
    else haut = milieu;
  }
  return bas;
}

function liensDepuisDoc(doc, pos) {
  const liens = [];
  plagesSource(doc).forEach((plage) => {
    const debut = premierIndexAu(pos, plage.from);
    const fin = premierIndexAu(pos, plage.to);
    if (fin > debut) liens.push({ debut, fin, refs: plage.refs });
  });
  return liens;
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
    if (nature) paragraphes.push({ debut: debutParagraphe, fin: texte.length, nature, confiance: confianceValide(noeud.attrs.confiance) });
    return false;
  });
  pos.push(pos.length ? pos[pos.length - 1] + 1 : 0);
  return construire({ section, langue, texte, pos, avant, paragraphes, liens: liensDepuisDoc(doc, pos) });
}

function versContexte(entree, avant) {
  if (entree && Array.isArray(entree.phrases) && Array.isArray(entree.pos)) return avant && !entree.avant ? { ...entree, avant } : entree;
  return contexteDepuisTexte({ ...entree, avant: entree.avant || avant });
}

function convertir(regle, contexte, brute, vues) {
  if (!brute || !(brute.fin > brute.debut)) return null;
  const extrait = contexte.texte.slice(brute.debut, brute.fin);
  const phrase = phraseContenant(contexte, brute.debut);
  const passage = brute.passage !== undefined ? brute.passage : `${phrase ? phrase.texte : ''}\u0000${extrait}`;
  const id = empreinte(regle.id, contexte.section, passage);
  if (vues.has(id)) return null;
  vues.add(id);
  const remarque = {
    regle: regle.id,
    section: contexte.section,
    de: contexte.pos[brute.debut],
    a: contexte.pos[brute.fin - 1] + 1,
    extrait,
    message: brute.message,
    empreinte: id,
  };
  if (typeof brute.suggestion === 'string') remarque.suggestion = brute.suggestion;
  return remarque;
}

const parLangue = (regles, langue) => regles.filter((r) => r.langues.includes(langue));
const estRapport = (regle) => regle.portee === 'rapport' && typeof regle.verifierRapport === 'function';

export function analyser(regles, entrees, donnees) {
  const contextes = [];
  let cumul = '';
  entrees.forEach((entree) => {
    const contexte = versContexte(entree, cumul);
    contextes.push(contexte);
    cumul = `${cumul}\n${contexte.texte}`;
  });
  const vues = contextes.map(() => new Set());
  const listes = contextes.map((contexte, i) => {
    const liste = [];
    parLangue(regles.filter((r) => !estRapport(r)), contexte.langue).forEach((regle) => {
      regle.verifier(contexte, donnees).forEach((brute) => {
        const remarque = convertir(regle, contexte, brute, vues[i]);
        if (remarque) liste.push(remarque);
      });
    });
    return liste;
  });
  regles.filter(estRapport).forEach((regle) => {
    const concernes = contextes.filter((c) => regle.langues.includes(c.langue));
    if (!concernes.length) return;
    regle.verifierRapport(concernes, donnees).forEach((brute) => {
      const i = contextes.findIndex((c) => c.section === brute.section && regle.langues.includes(c.langue));
      if (i < 0) return;
      const remarque = convertir(regle, contextes[i], brute, vues[i]);
      if (remarque) listes[i].push(remarque);
    });
  });
  return listes.flatMap((liste) => liste.sort((x, y) => x.de - y.de));
}

export function analyserTexte(regles, entree, donnees) {
  return analyser(regles, [entree], donnees);
}
