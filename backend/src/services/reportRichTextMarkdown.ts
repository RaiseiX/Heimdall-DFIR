import { isNewLinkAllowed, lienAutorise, type Bloc, type Span } from './reportRichTextModel';

type LinkRule = (href: string) => boolean;

const LIEN_RE = /\[([^\]\n]*)\]\(([^)\s]+)\)/g;

function spansDepuisTexte(texte: string, accepts: LinkRule): Span[] {
  const spans: Span[] = [];
  const ajouter = (t: string, extra: Partial<Span> = {}) => {
    if (!t) return;
    const dernier = spans[spans.length - 1];
    if (!extra.link && dernier && !dernier.link) dernier.text += t;
    else spans.push({ text: t, ...extra });
  };
  let curseur = 0;
  LIEN_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = LIEN_RE.exec(texte)) !== null) {
    if (!accepts(m[2]) || !m[1]) continue;
    ajouter(texte.slice(curseur, m.index));
    ajouter(m[1], { link: m[2] });
    curseur = m.index + m[0].length;
  }
  ajouter(texte.slice(curseur));
  return spans;
}

function spansDepuisLignes(lignes: string[], accepts: LinkRule): Span[] {
  const spans: Span[] = [];
  lignes.forEach((ligne, i) => {
    if (i > 0) spans.push({ text: '\n' });
    spans.push(...spansDepuisTexte(ligne, accepts));
  });
  return spans;
}

const TITRE_RE = /^(#{1,3}) +(.*)$/;
const PUCE_RE = /^[-*] +(.*)$/;
const NUM_RE = /^\d+[.)] +(.*)$/;
const CITATION_RE = /^> ?(.*)$/;
const CLOTURE_RE = /^```/;

function debutDeBloc(ligne: string): boolean {
  return CLOTURE_RE.test(ligne) || TITRE_RE.test(ligne) || PUCE_RE.test(ligne) || NUM_RE.test(ligne) || CITATION_RE.test(ligne);
}

export function texteVersBlocs(texte: string, { newLinks = false }: { newLinks?: boolean } = {}): Bloc[] {
  const accepts = newLinks ? isNewLinkAllowed : lienAutorise;
  const lignes = String(texte ?? '').replace(/\r\n?/g, '\n').split('\n');
  const blocs: Bloc[] = [];
  let i = 0;
  while (i < lignes.length) {
    const ligne = lignes[i];
    if (!ligne.trim()) {
      i += 1;
      continue;
    }
    if (CLOTURE_RE.test(ligne)) {
      const corps: string[] = [];
      i += 1;
      while (i < lignes.length && !CLOTURE_RE.test(lignes[i])) {
        corps.push(lignes[i]);
        i += 1;
      }
      i += 1;
      blocs.push({ type: 'codeBlock', text: corps.join('\n') });
      continue;
    }
    const titre = TITRE_RE.exec(ligne);
    if (titre) {
      blocs.push({ type: 'heading', level: titre[1].length as 1 | 2 | 3, spans: spansDepuisTexte(titre[2], accepts) });
      i += 1;
      continue;
    }
    const puce = PUCE_RE.exec(ligne);
    const num = NUM_RE.exec(ligne);
    if (puce || num) {
      const motif = puce ? PUCE_RE : NUM_RE;
      const items: Bloc[][] = [];
      while (i < lignes.length) {
        const mm = motif.exec(lignes[i]);
        if (!mm) break;
        items.push([{ type: 'paragraph', spans: spansDepuisTexte(mm[1], accepts) }]);
        i += 1;
      }
      blocs.push({ type: puce ? 'bulletList' : 'orderedList', items });
      continue;
    }
    if (CITATION_RE.test(ligne)) {
      const interieur: string[] = [];
      while (i < lignes.length) {
        const mm = CITATION_RE.exec(lignes[i]);
        if (!mm) break;
        interieur.push(mm[1]);
        i += 1;
      }
      blocs.push({ type: 'blockquote', blocs: texteVersBlocs(interieur.join('\n'), { newLinks }) });
      continue;
    }
    const para: string[] = [];
    while (i < lignes.length && lignes[i].trim() && (para.length === 0 || !debutDeBloc(lignes[i]))) {
      para.push(lignes[i]);
      i += 1;
    }
    blocs.push({ type: 'paragraph', spans: spansDepuisLignes(para, accepts) });
  }
  return blocs;
}
