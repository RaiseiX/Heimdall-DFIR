import * as Y from 'yjs';
import { createHash } from 'crypto';
import { CLES_SECTIONS } from './reportDraftMigration';
import { FRAGMENT } from './reportRichText';
import { TLP_META_KEY, audienceMetaKey } from './reportAudienceModel';
import { readPageMargins } from './reportPageMargins';
import { ALL_SECTION_KEYS, EXTRA_KEYS, INTERIM_SOURCE_META, SECTION_ORDER_META, sectionTitleKey } from './reportCustomSections';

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

export const CLES_MISE_EN_PAGE = ['table_matieres', 'liste_figures', 'titres_numerotes'] as const;

function miseEnPageActive(meta: Y.Map<unknown>): Record<string, true> | null {
  const actives: Record<string, true> = {};
  for (const cle of CLES_MISE_EN_PAGE) if (meta.get(cle) === true) actives[cle] = true;
  return Object.keys(actives).length > 0 ? actives : null;
}

export function reglagesMiseEnPage(ydoc: Uint8Array): Record<string, boolean> {
  const doc = new Y.Doc();
  try {
    Y.applyUpdate(doc, ydoc, 'version');
    const meta = doc.getMap('meta');
    const reglages: Record<string, boolean> = {};
    for (const cle of CLES_MISE_EN_PAGE) reglages[cle] = meta.get(cle) === true;
    return reglages;
  } finally {
    doc.destroy();
  }
}

function sectionAudiences(meta: Y.Map<unknown>): Record<string, unknown> | null {
  const entries: Record<string, unknown> = {};
  for (const cle of ALL_SECTION_KEYS) if (meta.has(audienceMetaKey(cle))) entries[cle] = meta.get(audienceMetaKey(cle));
  return Object.keys(entries).length > 0 ? entries : null;
}

function sectionTitles(meta: Y.Map<unknown>): Record<string, unknown> | null {
  const entries: Record<string, unknown> = {};
  for (const key of EXTRA_KEYS) if (meta.has(sectionTitleKey(key))) entries[key] = meta.get(sectionTitleKey(key));
  return Object.keys(entries).length > 0 ? entries : null;
}

export function contenuCanonique(doc: Y.Doc): string {
  const meta = doc.getMap('meta');
  const miseEnPage = miseEnPageActive(meta);
  const audiences = sectionAudiences(meta);
  const pageMargins = readPageMargins(meta);
  const titles = sectionTitles(meta);
  // Any content counts, titled or not, so that nothing can stay outside the fingerprint.
  const extras = EXTRA_KEYS.filter((key) => titles?.[key] !== undefined || doc.getXmlFragment(FRAGMENT(key)).length > 0);
  const charge = {
    v: 1,
    format: meta.get('format') ?? null,
    meta: {
      ia_utilisee: meta.get('ia_utilisee') ?? null,
      ia_modele: meta.get('ia_modele') ?? null,
      ...(miseEnPage ? { mise_en_page: miseEnPage } : {}),
      ...(meta.has(TLP_META_KEY) ? { tlp: meta.get(TLP_META_KEY) } : {}),
      ...(audiences ? { audiences } : {}),
      ...(pageMargins ? { page_margins: pageMargins } : {}),
      ...(titles ? { section_titles: titles } : {}),
      ...(meta.has(INTERIM_SOURCE_META) ? { interim_source: meta.get(INTERIM_SOURCE_META) } : {}),
      ...(meta.has(SECTION_ORDER_META) ? { section_order: meta.get(SECTION_ORDER_META) } : {}),
    },
    sections: [...CLES_SECTIONS, ...extras].map((cle) => [cle, noeudsDe(doc.getXmlFragment(FRAGMENT(cle)).toArray())]),
  };
  return JSON.stringify(canonicalize(charge));
}

export function hashContenu(texte: string): string {
  return createHash('sha256').update(texte, 'utf8').digest('hex');
}
