import * as Y from 'yjs';
import { FRAGMENT, ecrireBlocs, texteVersBlocs } from './reportRichText';

export const SECTIONS_NARRATIF = [
  'executive_summary', 'key_findings', 'ioc_analysis',
  'mitre_analysis', 'timeline_narrative', 'recommendations',
];

export const NOTE_ANALYSTE = 'analyst_note';

export const CLES_SECTIONS = [...SECTIONS_NARRATIF, NOTE_ANALYSTE];

export const FORMAT_RICHE = 2;

export function migrerBrouillon(doc: Y.Doc): boolean {
  const meta = doc.getMap('meta');
  if (meta.get('format') === FORMAT_RICHE) return false;
  doc.transact(() => {
    for (const cle of CLES_SECTIONS) {
      const fragment = doc.getXmlFragment(FRAGMENT(cle));
      if (fragment.length > 0) continue;
      const texte = doc.getText(cle).toString();
      if (!texte) continue;
      ecrireBlocs(fragment, texteVersBlocs(texte));
    }
    meta.set('format', FORMAT_RICHE);
  }, 'migration');
  return true;
}
