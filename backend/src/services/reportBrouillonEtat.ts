import * as Y from 'yjs';
import { draftLayout, keysWithContent } from './reportCustomSections';
import { CLES_SECTIONS, migrerBrouillon } from './reportDraftMigration';
import { CLES_MISE_EN_PAGE } from './reportCanonique';
import { Bloc, FRAGMENT, blocsVersTexte, contientIa, lireBlocs } from './reportRichText';

export interface BrouillonEtat {
  blocs: Record<string, Bloc[]>;
  texte: Record<string, string>;
  iaUtilisee: boolean;
  iaNonValidee: Record<string, boolean>;
  modeleIa: string | null;
  miseEnPage: Record<string, boolean>;
  titres?: Record<string, string>;
  ordre?: string[];
}

function premierModele(blocs: Bloc[]): string | null {
  let trouve: string | null = null;
  const parcourir = (liste: Bloc[]): void => {
    for (const b of liste) {
      if (trouve) return;
      const spans = b.type === 'paragraph' || b.type === 'heading' ? [b.spans]
        : b.type === 'table' ? b.rows.flatMap((r) => r.cells) : [];
      for (const s of spans.flat()) if (s.ia) { trouve = s.ia; return; }
      if (b.type === 'bulletList' || b.type === 'orderedList') b.items.forEach(parcourir);
      else if (b.type === 'taskList') b.items.forEach((it) => parcourir(it.blocs));
      else if (b.type === 'blockquote' || b.type === 'callout') parcourir(b.blocs);
    }
  };
  parcourir(blocs);
  return trouve;
}

export function brouillonDepuisEtat(ydoc: Uint8Array): BrouillonEtat {
  const doc = new Y.Doc();
  try {
    Y.applyUpdate(doc, ydoc, 'version');
    migrerBrouillon(doc);
    const blocs: Record<string, Bloc[]> = {};
    const texte: Record<string, string> = {};
    const iaNonValidee: Record<string, boolean> = {};
    let modeleIa: string | null = null;
    for (const cle of keysWithContent(doc, CLES_SECTIONS, FRAGMENT)) {
      const lus = lireBlocs(doc.getXmlFragment(FRAGMENT(cle)));
      blocs[cle] = lus;
      texte[cle] = blocsVersTexte(lus);
      iaNonValidee[cle] = contientIa(lus);
      if (!modeleIa) modeleIa = premierModele(lus);
    }
    const meta = doc.getMap('meta');
    if (!modeleIa) {
      const valeur = meta.get('ia_modele');
      if (typeof valeur === 'string' && valeur) modeleIa = valeur;
    }
    const miseEnPage: Record<string, boolean> = {};
    for (const cle of CLES_MISE_EN_PAGE) miseEnPage[cle] = meta.get(cle) === true;
    return { blocs, texte, iaUtilisee: meta.get('ia_utilisee') === true, iaNonValidee, modeleIa, miseEnPage, ...draftLayout(meta) };
  } finally {
    doc.destroy();
  }
}
