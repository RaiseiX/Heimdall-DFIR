import { newReportLink } from '../../../utils/safeUrl.js';

const LIEN = /\[([^\]\n]+)\]\(([^)\s]+)\)/g;

function texte(valeur, marks) {
  return marks ? { type: 'text', text: valeur, marks } : { type: 'text', text: valeur };
}

function enLigne(ligne) {
  const noeuds = [];
  let curseur = 0;
  LIEN.lastIndex = 0;
  let m = LIEN.exec(ligne);
  while (m) {
    const href = newReportLink(m[2]);
    if (href) {
      if (m.index > curseur) noeuds.push(texte(ligne.slice(curseur, m.index)));
      noeuds.push(texte(m[1], [{ type: 'link', attrs: { href } }]));
      curseur = m.index + m[0].length;
    }
    m = LIEN.exec(ligne);
  }
  if (curseur < ligne.length) noeuds.push(texte(ligne.slice(curseur)));
  return noeuds;
}

function enLignes(lignes) {
  const contenu = [];
  lignes.forEach((ligne, i) => {
    if (i > 0) contenu.push({ type: 'hardBreak' });
    contenu.push(...enLigne(ligne));
  });
  return contenu;
}

function paragraphe(lignes) {
  const contenu = enLignes(lignes);
  return contenu.length ? { type: 'paragraph', content: contenu } : { type: 'paragraph' };
}

const TITRE = /^(#{1,3}) +(.*)$/;
const PUCE = /^[-*] +(.*)$/;
const NUMERO = /^\d+[.)] +(.*)$/;
const CITATION = /^> ?(.*)$/;
const CLOTURE = /^```/;

function debutDeBloc(ligne) {
  return CLOTURE.test(ligne) || TITRE.test(ligne) || PUCE.test(ligne) || NUMERO.test(ligne) || CITATION.test(ligne);
}

function liste(type, lignes, motif) {
  return {
    type,
    content: lignes.map((l) => ({
      type: 'listItem',
      content: [paragraphe([l.match(motif)[1]])],
    })),
  };
}

function texteVersBlocs(lignes) {
  const blocs = [];
  let i = 0;
  while (i < lignes.length) {
    const ligne = lignes[i];
    if (!ligne.trim()) {
      i += 1;
      continue;
    }
    if (CLOTURE.test(ligne)) {
      const code = [];
      i += 1;
      while (i < lignes.length && !CLOTURE.test(lignes[i])) {
        code.push(lignes[i]);
        i += 1;
      }
      i += 1;
      const brut = code.join('\n');
      blocs.push(brut ? { type: 'codeBlock', content: [texte(brut)] } : { type: 'codeBlock' });
      continue;
    }
    const titre = TITRE.exec(ligne);
    if (titre) {
      blocs.push({
        type: 'heading',
        attrs: { level: titre[1].length },
        content: titre[2] ? enLigne(titre[2]) : [],
      });
      i += 1;
      continue;
    }
    const motif = PUCE.test(ligne) ? PUCE : NUMERO.test(ligne) ? NUMERO : null;
    if (motif) {
      const groupe = [];
      while (i < lignes.length && motif.test(lignes[i])) {
        groupe.push(lignes[i]);
        i += 1;
      }
      blocs.push(liste(motif === PUCE ? 'bulletList' : 'orderedList', groupe, motif));
      continue;
    }
    if (CITATION.test(ligne)) {
      const interieur = [];
      while (i < lignes.length && CITATION.test(lignes[i])) {
        interieur.push(lignes[i].match(CITATION)[1]);
        i += 1;
      }
      const dedans = texteVersBlocs(interieur);
      blocs.push({ type: 'blockquote', content: dedans.length ? dedans : [{ type: 'paragraph' }] });
      continue;
    }
    const groupe = [];
    while (i < lignes.length && lignes[i].trim() && (groupe.length === 0 || !debutDeBloc(lignes[i]))) {
      groupe.push(lignes[i]);
      i += 1;
    }
    blocs.push(paragraphe(groupe));
  }
  return blocs;
}

export function texteVersContenu(valeur) {
  const lignes = String(valeur ?? '').replace(/\r\n?/g, '\n').split('\n');
  const blocs = texteVersBlocs(lignes);
  return { type: 'doc', content: blocs.length ? blocs : [{ type: 'paragraph' }] };
}

export default texteVersContenu;
