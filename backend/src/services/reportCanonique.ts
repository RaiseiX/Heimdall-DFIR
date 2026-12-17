import * as Y from 'yjs';
import { createHash } from 'crypto';
import { CLES_SECTIONS } from './reportDraftMigration';
import { FRAGMENT } from './reportRichText';

const { canonicalize } = require('./auditChain');

export const HASH_ALGO = 'sha256-c1';

function noeudsDe(enfants: any[]): any[] {
  const sortie: any[] = [];
  for (const enfant of enfants) {
    if (enfant instanceof Y.XmlText) {
      for (const run of enfant.toDelta() as any[]) {
        if (typeof run.insert !== 'string') continue;
        sortie.push({ t: run.insert, m: run.attributes ?? {} });
      }
    } else if (enfant instanceof Y.XmlElement) {
      const noeud: any = { n: enfant.nodeName, c: noeudsDe(enfant.toArray()) };
      const attributs: Record<string, unknown> = { ...enfant.getAttributes() };
      if (enfant.nodeName === 'paragraph') {
        if (attributs.nature === null) delete attributs.nature;
        if (attributs.confiance === null) delete attributs.confiance;
      }
      if (Object.keys(attributs).length > 0) noeud.a = attributs;
      sortie.push(noeud);
    }
  }
  return sortie;
}

export function contenuCanonique(doc: Y.Doc): string {
  const meta = doc.getMap('meta');
  const charge = {
    v: 1,
    format: meta.get('format') ?? null,
    meta: { ia_utilisee: meta.get('ia_utilisee') ?? null, ia_modele: meta.get('ia_modele') ?? null },
    sections: CLES_SECTIONS.map((cle) => [cle, noeudsDe(doc.getXmlFragment(FRAGMENT(cle)).toArray())]),
  };
  return JSON.stringify(canonicalize(charge));
}

export function hashContenu(texte: string): string {
  return createHash('sha256').update(texte, 'utf8').digest('hex');
}
