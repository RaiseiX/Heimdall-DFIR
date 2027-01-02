import { type Bloc, type Confiance, type Nature, type Span } from './reportRichTextModel';

function texteSpans(spans: Span[]): string {
  return spans.map((s) => (s.note !== undefined ? ` [note : ${s.note}]` : s.link ? `[${s.text}](${s.link})` : s.text)).join('');
}

function prefixer(texte: string, premier: string, suite: string): string {
  return texte
    .split('\n')
    .map((l, i) => (i === 0 ? premier : suite) + l)
    .join('\n');
}

const LIBELLE_NATURE: Record<Nature, string> = { constat: 'Constat', interpretation: 'Interprétation', hypothese: 'Hypothèse' };
const LIBELLE_CONFIANCE: Record<Confiance, string> = { faible: 'faible', moyenne: 'moyenne', elevee: 'élevée' };

export function reperePourTexte(nature: Nature | undefined, confiance: Confiance | undefined): string {
  if (!nature) return '';
  const avecConfiance = confiance && nature !== 'constat' ? `, confiance ${LIBELLE_CONFIANCE[confiance]}` : '';
  return `[${LIBELLE_NATURE[nature]}${avecConfiance}] `;
}

function texteBloc(b: Bloc): string {
  switch (b.type) {
    case 'paragraph':
      return reperePourTexte(b.nature, b.confiance) + texteSpans(b.spans);
    case 'heading':
      return '#'.repeat(b.level) + ' ' + texteSpans(b.spans);
    case 'bulletList':
      return b.items.map((it) => prefixer(blocsVersTexte(it), '- ', '  ')).join('\n');
    case 'orderedList':
      return b.items.map((it, i) => prefixer(blocsVersTexte(it), `${i + 1}. `, '   ')).join('\n');
    case 'taskList':
      return b.items.map((it) => prefixer(blocsVersTexte(it.blocs), it.checked ? '- [x] ' : '- [ ] ', '  ')).join('\n');
    case 'blockquote':
      return prefixer(blocsVersTexte(b.blocs), '> ', '> ');
    case 'callout':
      return [b.title, blocsVersTexte(b.blocs)].filter(Boolean).join('\n');
    case 'codeBlock':
      return '```\n' + b.text + '\n```';
    case 'table':
      return (b.legende ? [b.legende] : [])
        .concat(b.rows.map((r) => '| ' + r.cells.map((c) => texteSpans(c).replace(/\n/g, ' ')).join(' | ') + ' |'))
        .concat(b.tronque ? ['[texte tronqué]'] : [])
        .join('\n');
    case 'image':
      return b.legende ?? '';
    case 'tronque':
      return '[texte tronqué]';
    default:
      return '';
  }
}

export function blocsVersTexte(blocs: Bloc[]): string {
  return blocs.filter((b) => b.type !== 'pageBreak' && b.type !== 'removedPassage' && !(b.type === 'image' && !b.legende)).map(texteBloc).join('\n\n');
}

const BLOCS_SANS_TEXTE = new Set(['image', 'blocSource', 'blocAnalyse']);

export function estBlocSansTexte(type: unknown): boolean {
  return typeof type === 'string' && BLOCS_SANS_TEXTE.has(type);
}

export function aDuContenu(blocs: Bloc[] | null | undefined): boolean {
  if (!Array.isArray(blocs)) return false;
  return hasTextlessBlock(blocs) || blocsVersTexte(blocs).trim() !== '';
}

const hasTextlessBlock = (blocs: Bloc[]): boolean =>
  blocs.some((b) => estBlocSansTexte(b.type) || (b.type === 'callout' && hasTextlessBlock(b.blocs)));

export function narratifRedige(
  etat: { texte?: Record<string, unknown>; blocs?: Record<string, Bloc[]> } | null | undefined,
  cles: readonly string[],
): Record<string, string> | null {
  const narratif: Record<string, string> = {};
  for (const cle of cles) {
    const brut = etat?.texte?.[cle];
    const texte = typeof brut === 'string' ? brut : '';
    if (texte.trim() || hasTextlessBlock(etat?.blocs?.[cle] ?? [])) narratif[cle] = texte;
  }
  return Object.keys(narratif).length ? narratif : null;
}

function spansContiennentIa(spans: Span[]): boolean {
  return spans.some((s) => s.ia !== undefined);
}

export function contientIa(blocs: Bloc[]): boolean {
  return blocs.some((b) => {
    switch (b.type) {
      case 'paragraph':
      case 'heading':
        return spansContiennentIa(b.spans);
      case 'bulletList':
      case 'orderedList':
        return b.items.some(contientIa);
      case 'taskList':
        return b.items.some((it) => contientIa(it.blocs));
      case 'blockquote':
      case 'callout':
        return contientIa(b.blocs);
      case 'table':
        return b.rows.some((r) => r.cells.some(spansContiennentIa));
      default:
        return false;
    }
  });
}
