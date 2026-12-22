import { createHash } from 'crypto';
import { hashDepuisYdoc } from './reportHistoryStore';
import { couverture, lireDocument } from './reportCouverture';
import { resoudreLiens, LIENS_RESOLUTION_MAX } from './reportLiensResolution';
import type { Ref } from './reportLiensModele';
import { cleRef } from './reportLiensVersion';
import { compterCommentairesOuverts, compterSuggestionsYdoc } from './reportSuggestions';
import type { Queryable } from './reportHistoryStore';

type Base = { query: (sql: string, params?: unknown[]) => Promise<{ rows: any[] }> };

export const ITEMS_MAX = 50;
export const PIECES_NUMEROTEES_MAX = 1000;
export const DELAI_VERIFICATION = '5000ms';

export type ResumeVerification = {
  empreinte: string;
  condenseCompteurs: string;
  liens: {
    a_reverifier: number;
    introuvables: number;
    supprimees: number;
    items: { t: string; id: string; statut: string; libelle?: string }[];
  };
  non_sources: { n: number; items: { section: string; extrait: string }[] };
  couverture: {
    non_couverts: number;
    ecartes: number;
    tronque: boolean;
    items: { type: string; id: string; libelle: string; statut: string; ecart_perime?: true }[];
  };
  pieces_non_numerotees: number;
  ia_non_validee: string[];
  suggestions_en_attente: number;
  commentaires_non_resolus: number;
};

export const reste = (r: ResumeVerification): boolean =>
  r.liens.a_reverifier + r.liens.introuvables + r.liens.supprimees + r.non_sources.n + r.couverture.non_couverts + r.pieces_non_numerotees + r.commentaires_non_resolus > 0
  || r.couverture.tronque;

export type Compteurs = {
  liens_a_reverifier: number;
  liens_introuvables: number;
  liens_supprimes: number;
  non_sources: number;
  non_couverts: number;
  ecartes: number;
  couverture_tronquee: boolean;
  pieces_non_numerotees: number;
  suggestions_en_attente: number;
  commentaires_non_resolus: number;
};

export function condenserCompteurs(c: Record<string, unknown>): string {
  const trie: Record<string, unknown> = {};
  for (const cle of Object.keys(c).sort()) trie[cle] = c[cle];
  return createHash('sha256').update(JSON.stringify(trie), 'utf8').digest('hex');
}

export const compteurs = (r: ResumeVerification): Compteurs => ({
  liens_a_reverifier: r.liens.a_reverifier,
  liens_introuvables: r.liens.introuvables,
  liens_supprimes: r.liens.supprimees,
  non_sources: r.non_sources.n,
  non_couverts: r.couverture.non_couverts,
  ecartes: r.couverture.ecartes,
  couverture_tronquee: r.couverture.tronque,
  pieces_non_numerotees: r.pieces_non_numerotees,
  suggestions_en_attente: r.suggestions_en_attente,
  commentaires_non_resolus: r.commentaires_non_resolus,
});

export const targetDigest = (r: ResumeVerification, target: { audience: string | null; tlp: string | null }, templateRevisionId: string | null): string =>
  condenserCompteurs({ ...compteurs(r), audience: target.audience ?? 'full', tlp: target.tlp, template_revision_id: templateRevisionId });

function refsUniques(refs: Ref[]): Ref[] {
  const vues = new Set<string>();
  const sortie: Ref[] = [];
  for (const r of refs) {
    const k = `${cleRef(r)}:${r.v}`;
    if (vues.has(k)) continue;
    vues.add(k);
    sortie.push(r);
  }
  return sortie;
}

export async function resumer(db: Base, caseId: string, ydoc: Uint8Array): Promise<ResumeVerification> {
  const lecture = lireDocument(ydoc);
  const liens: ResumeVerification['liens'] = { a_reverifier: 0, introuvables: 0, supprimees: 0, items: [] };
  const uniques = refsUniques(lecture.refs);
  for (let i = 0; i < uniques.length; i += LIENS_RESOLUTION_MAX) {
    const { resolutions } = await resoudreLiens(db, caseId, uniques.slice(i, i + LIENS_RESOLUTION_MAX));
    for (const r of resolutions) {
      let compte = true;
      if (r.statut === 'a_reverifier') liens.a_reverifier += 1;
      else if (r.statut === 'introuvable') liens.introuvables += 1;
      else if (r.statut === 'supprimee') liens.supprimees += 1;
      else compte = false;
      if (compte && liens.items.length < ITEMS_MAX) {
        liens.items.push({ t: r.t, id: r.id, statut: r.statut, ...(r.actuel ? { libelle: r.actuel.libelle } : {}) });
      }
    }
  }
  const cov = await couverture(db, caseId, ydoc);
  const aSignaler = cov.elements.filter((e) => e.statut === 'non_couvert' || e.statut === 'cite_sans_lien');
  const resume: ResumeVerification = {
    empreinte: hashDepuisYdoc(ydoc),
    condenseCompteurs: '',
    liens,
    non_sources: { n: lecture.nonSources.length, items: lecture.nonSources.slice(0, ITEMS_MAX) },
    couverture: {
      non_couverts: aSignaler.length,
      ecartes: cov.elements.filter((e) => e.statut === 'ecarte').length,
      tronque: cov.tronque,
      items: aSignaler.slice(0, ITEMS_MAX).map((e) => ({
        type: e.type, id: e.id, libelle: e.libelle, statut: e.statut, ...(e.ecart_perime ? { ecart_perime: true as const } : {}),
      })),
    },
    pieces_non_numerotees: Math.max(0, lecture.preuvesCitees - PIECES_NUMEROTEES_MAX),
    ia_non_validee: lecture.iaNonValidee,
    suggestions_en_attente: compterSuggestionsYdoc(ydoc),
    commentaires_non_resolus: await compterCommentairesOuverts(db as unknown as Queryable, caseId),
  };
  resume.condenseCompteurs = condenserCompteurs(compteurs(resume));
  return resume;
}

export async function resumerBorne(db: Base, caseId: string, ydoc: Uint8Array, delai: string = DELAI_VERIFICATION): Promise<ResumeVerification> {
  await db.query(`SET LOCAL statement_timeout = '${delai}'`);
  try {
    return await resumer(db, caseId, ydoc);
  } finally {
    await db.query('RESET statement_timeout').catch(() => undefined);
  }
}

export const COHERENCE_MAX = 200;
export const COHERENCE_EMPREINTE_RE = /^[0-9a-f]{1,32}$/;
const EMPREINTE_RE = /^[0-9a-f]{64}$/;

export type Confirmation = { empreinte: string; condense?: string; coherence: string[] };

export function lireConfirmation(valeur: unknown): Confirmation | null | undefined {
  if (valeur === undefined) return null;
  if (valeur === null || typeof valeur !== 'object' || Array.isArray(valeur)) return undefined;
  const o = valeur as Record<string, unknown>;
  for (const cle of Object.keys(o)) if (cle !== 'empreinte' && cle !== 'condense' && cle !== 'coherence') return undefined;
  if (typeof o.empreinte !== 'string' || !EMPREINTE_RE.test(o.empreinte)) return undefined;
  if (o.condense !== undefined && (typeof o.condense !== 'string' || !EMPREINTE_RE.test(o.condense))) return undefined;
  let coherence: string[] = [];
  if (o.coherence !== undefined) {
    if (!Array.isArray(o.coherence) || o.coherence.length > COHERENCE_MAX) return undefined;
    if (!o.coherence.every((e) => typeof e === 'string' && COHERENCE_EMPREINTE_RE.test(e))) return undefined;
    coherence = [...new Set(o.coherence as string[])];
  }
  return { empreinte: o.empreinte, ...(o.condense !== undefined ? { condense: o.condense as string } : {}), coherence };
}
