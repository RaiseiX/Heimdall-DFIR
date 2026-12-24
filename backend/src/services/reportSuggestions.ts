import * as Y from 'yjs';
import { ALL_SECTION_KEYS } from './reportCustomSections';
import { FRAGMENT } from './reportRichText';
import type { Queryable, ApresJournal } from './reportHistoryStore';
import type { OptionsEditionAuditee, EtatGele } from './yDocRegistry';
import type { Pool } from 'pg';

const PROFONDEUR_MAX = 64;

function collecter(parent: any, ids: Set<string>, profondeur: number): void {
  if (profondeur > PROFONDEUR_MAX) return;
  for (const enfant of parent.toArray() as any[]) {
    if (enfant instanceof Y.XmlText) {
      for (const op of enfant.toDelta() as Array<{ attributes?: Record<string, any> }>) {
        const marque = op.attributes?.suggestion;
        if (marque !== null && typeof marque === 'object') ids.add(String(marque.id));
      }
    } else if (enfant instanceof Y.XmlElement) {
      collecter(enfant, ids, profondeur + 1);
    }
  }
}

export function compterSuggestions(doc: Y.Doc): number {
  const ids = new Set<string>();
  for (const cle of ALL_SECTION_KEYS) collecter(doc.getXmlFragment(FRAGMENT(cle)), ids, 0);
  return ids.size;
}

export function compterSuggestionsYdoc(ydoc: Uint8Array): number {
  const doc = new Y.Doc();
  try {
    Y.applyUpdate(doc, ydoc);
    return compterSuggestions(doc);
  } finally {
    doc.destroy();
  }
}

export type SourceCommentaires = (db: Queryable, caseId: string) => Promise<number>;

const sourceInitiale: SourceCommentaires = async () => 0;
let source: SourceCommentaires = sourceInitiale;

export function definirSourceCommentaires(nouvelle: SourceCommentaires): () => void {
  const precedente = source;
  source = nouvelle;
  return () => { source = precedente; };
}

export function compterCommentairesOuverts(db: Queryable, caseId: string): Promise<number> {
  return source(db, caseId);
}

export const SUGGESTIONS_PAR_APPEL_MAX = 500;
export const JOURNAL_DECISIONS_MAX = 200;
const EXTRAIT_MAX = 300;
const ID_SUGGESTION_RE = /^[0-9a-f]{16}$/;

export class ErreurDecision extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export interface SuggestionListee {
  id: string;
  type: 'ajout' | 'retrait';
  auteur: string;
  section: string;
  extrait: string;
  position: number;
  ambigue?: true;
}

interface PassageMarque {
  id: string;
  type: 'ajout' | 'retrait';
  auteur: string;
  section: string;
  texte: Y.XmlText;
  debut: number;
  longueur: number;
  contenu: string;
}

function collecterPassages(parent: any, section: string, sortie: PassageMarque[], profondeur: number): void {
  if (profondeur > PROFONDEUR_MAX) return;
  for (const enfant of parent.toArray() as any[]) {
    if (enfant instanceof Y.XmlText) {
      let debut = 0;
      for (const op of enfant.toDelta() as Array<{ insert: unknown; attributes?: Record<string, any> }>) {
        const longueur = typeof op.insert === 'string' ? op.insert.length : 1;
        const marque = op.attributes?.suggestion;
        if (marque !== null && typeof marque === 'object') {
          sortie.push({
            id: String(marque.id),
            type: marque.t === 'retrait' ? 'retrait' : 'ajout',
            auteur: String(marque.auteur),
            section,
            texte: enfant,
            debut,
            longueur,
            contenu: typeof op.insert === 'string' ? op.insert : '',
          });
        }
        debut += longueur;
      }
    } else if (enfant instanceof Y.XmlElement) {
      collecterPassages(enfant, section, sortie, profondeur + 1);
    }
  }
}

function passagesDe(doc: Y.Doc): PassageMarque[] {
  const sortie: PassageMarque[] = [];
  for (const cle of ALL_SECTION_KEYS) collecterPassages(doc.getXmlFragment(FRAGMENT(cle)), cle, sortie, 0);
  return sortie;
}

export const SUGGESTIONS_DISTINCTES_MAX = 5000;
export const PAGE_DEFAUT = 100;
export const PAGE_MAX = 200;

function regrouper(passages: PassageMarque[], plafond: number = Infinity): SuggestionListee[] | null {
  const groupes = new Map<string, SuggestionListee>();
  const signatures = new Map<string, string>();
  for (const p of passages) {
    const signature = `${p.type}|${p.auteur}`;
    const existant = groupes.get(p.id);
    if (existant) {
      if (signatures.get(p.id) !== signature) existant.ambigue = true;
      existant.extrait = [...(existant.extrait + p.contenu)].slice(0, EXTRAIT_MAX).join('');
    } else {
      if (groupes.size >= plafond) return null;
      signatures.set(p.id, signature);
      groupes.set(p.id, {
        id: p.id,
        type: p.type,
        auteur: p.auteur,
        section: p.section,
        extrait: [...p.contenu].slice(0, EXTRAIT_MAX).join(''),
        position: groupes.size + 1,
      });
    }
  }
  return [...groupes.values()];
}

export function listerSuggestions(doc: Y.Doc): SuggestionListee[] {
  return regrouper(passagesDe(doc))!;
}

export function listerSuggestionsYdoc(ydoc: Uint8Array): SuggestionListee[] {
  const doc = new Y.Doc();
  try {
    Y.applyUpdate(doc, ydoc);
    return listerSuggestions(doc);
  } finally {
    doc.destroy();
  }
}

export interface PageSuggestions {
  suggestions: SuggestionListee[];
  total: number;
  suivante: number | null;
  tronque?: true;
}

export function listerSuggestionsPage(doc: Y.Doc, options: { limite?: number; apres?: number }): PageSuggestions {
  const demande = options.limite === undefined ? PAGE_DEFAUT : Math.trunc(Number(options.limite));
  const limite = Number.isFinite(demande) ? Math.min(Math.max(1, demande), PAGE_MAX) : PAGE_DEFAUT;
  const apres = Math.max(0, Math.trunc(Number(options.apres ?? 0)) || 0);
  const passages = passagesDe(doc);
  const groupes = regrouper(passages, SUGGESTIONS_DISTINCTES_MAX);
  if (groupes === null) {
    const ids = new Set<string>();
    for (const p of passages) ids.add(p.id);
    return { suggestions: [], total: ids.size, suivante: null, tronque: true };
  }
  const suivantes = groupes.filter((g) => g.position > apres);
  const page = suivantes.slice(0, limite);
  return {
    suggestions: page,
    total: groupes.length,
    suivante: suivantes.length > page.length ? page[page.length - 1].position : null,
  };
}

export function listerSuggestionsPageYdoc(ydoc: Uint8Array, options: { limite?: number; apres?: number }): PageSuggestions {
  const doc = new Y.Doc();
  try {
    Y.applyUpdate(doc, ydoc);
    return listerSuggestionsPage(doc, options);
  } finally {
    doc.destroy();
  }
}

export type DecisionSuggestion = 'acceptee' | 'refusee';

export interface ParametresDecision {
  caseId: string;
  acteur: { userId: string; role?: string | null; ip?: string | null };
  ids?: string[];
  toutes?: boolean;
  decision: DecisionSuggestion;
  surUpdate?: (update: Uint8Array) => void;
}

export interface ResultatDecision { decidees: number; decision: DecisionSuggestion; ignorees?: number; ambigues?: number }

export interface DependancesDecision {
  geler?: (pool: Pool, caseId: string) => Promise<EtatGele>;
  editerAudite?: (pool: Pool, caseId: string, options: OptionsEditionAuditee, change: (doc: Y.Doc) => void) => Promise<Uint8Array>;
}

const refusDecision = () => new ErreurDecision(403, 'decision_non_autorisee', 'Decision reservee');
const introuvable = () => new ErreurDecision(404, 'suggestion_introuvable', 'Suggestion introuvable');
const ambigue = () => new ErreurDecision(409, 'suggestion_ambigue', 'Suggestion partagee entre plusieurs auteurs ou types');
const trop = () => new ErreurDecision(413, 'trop_de_suggestions', 'Trop de suggestions pour un seul appel');

const minuscule = (v: unknown): string => (typeof v === 'string' ? v.toLowerCase() : '');

function dependancesParDefaut(deps: DependancesDecision): Required<DependancesDecision> {
  if (deps.geler && deps.editerAudite) return { geler: deps.geler, editerAudite: deps.editerAudite };
  const registre = require('./reportDocRegistry');
  return { geler: deps.geler ?? registre.geler, editerAudite: deps.editerAudite ?? registre.editerAudite };
}

async function verifierDroit(pool: Queryable, caseId: string, acteurId: string): Promise<void> {
  const { rows } = await pool.query('SELECT statut, demandeur_id FROM report_revues WHERE case_id = $1', [caseId]);
  const statut: string = rows[0] ? rows[0].statut : 'brouillon';
  if (statut === 'brouillon') return;
  if (statut === 'en_relecture' && rows[0].demandeur_id && minuscule(rows[0].demandeur_id) === acteurId) return;
  throw refusDecision();
}

function agir(p: PassageMarque, decision: DecisionSuggestion): 'retirer' | 'supprimer' {
  const garder = (p.type === 'ajout') === (decision === 'acceptee');
  return garder ? 'retirer' : 'supprimer';
}

function appliquerDecision(passages: PassageMarque[], decision: DecisionSuggestion): void {
  const parTexte = new Map<Y.XmlText, PassageMarque[]>();
  for (const p of passages) {
    const liste = parTexte.get(p.texte);
    if (liste) liste.push(p); else parTexte.set(p.texte, [p]);
  }
  for (const [texte, liste] of parTexte) {
    liste.sort((a, b) => b.debut - a.debut);
    for (const p of liste) {
      if (agir(p, decision) === 'supprimer') texte.delete(p.debut, p.longueur);
      else texte.format(p.debut, p.longueur, { suggestion: null });
    }
  }
}

function caracteresAcceptes(passages: PassageMarque[], decision: DecisionSuggestion): number {
  if (decision !== 'acceptee') return 0;
  let n = 0;
  for (const p of passages) if (p.type === 'ajout') n += p.contenu.length;
  return n;
}

export async function decider(pool: Pool, params: ParametresDecision, deps: DependancesDecision = {}): Promise<ResultatDecision> {
  const caseId = String(params.caseId).toLowerCase();
  const { decision, acteur } = params;
  const acteurId = minuscule(acteur.userId);
  const aIds = Array.isArray(params.ids);
  if ((decision !== 'acceptee' && decision !== 'refusee') || aIds === (params.toutes === true) || (aIds && params.ids!.length === 0)) {
    throw new ErreurDecision(400, 'parametres', 'Parametres invalides');
  }
  if (aIds && params.ids!.length > SUGGESTIONS_PAR_APPEL_MAX) throw trop();

  await verifierDroit(pool, caseId, acteurId);

  const { geler, editerAudite } = dependancesParDefaut(deps);
  const gele = await geler(pool, caseId);
  if (gele.modificationsExclues === true) throw new ErreurDecision(409, 'modifications_non_enregistrees', 'Des modifications ne sont pas encore enregistrees');
  const existantes = listerSuggestionsYdoc(gele.ydoc);

  let cibles: string[];
  let ignorees = 0;
  let ambigues = 0;
  if (aIds) {
    cibles = [...new Set(params.ids!.map((i) => String(i)))];
    const connues = new Map(existantes.map((s) => [s.id, s]));
    for (const id of cibles) if (!ID_SUGGESTION_RE.test(id) || !connues.has(id)) throw introuvable();
    for (const id of cibles) if (connues.get(id)!.ambigue) throw ambigue();
    for (const id of cibles) if (minuscule(connues.get(id)!.auteur) === acteurId) throw refusDecision();
  } else {
    if (existantes.length > SUGGESTIONS_PAR_APPEL_MAX) throw trop();
    ambigues = existantes.filter((s) => s.ambigue).length;
    const admises = existantes.filter((s) => !s.ambigue && minuscule(s.auteur) !== acteurId);
    ignorees = existantes.length - ambigues - admises.length;
    cibles = admises.map((s) => s.id);
  }
  const retour = (decidees: number): ResultatDecision => ({ decidees, decision, ...(ignorees > 0 ? { ignorees } : {}), ...(ambigues > 0 ? { ambigues } : {}) });
  if (cibles.length === 0) return retour(0);

  let appliquees: SuggestionListee[] = [];
  const options: OptionsEditionAuditee = {
    userId: acteur.userId,
    origine: 'editeur',
    nature: 'suggestion',
    carAjoutesAcceptes: 0,
    auditer: (async (client, ctx) => {
      for (const s of appliquees) {
        await client.query(
          `INSERT INTO report_suggestion_decisions
             (case_id, suggestion_id, type, auteur_id, decideur_id, decision, extrait, section, log_seq)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
          [caseId, s.id, s.type, s.auteur, acteur.userId, decision, s.extrait, s.section, ctx.logSeq],
        );
      }
      const { auditCritical } = require('../middleware/auth');
      await auditCritical(client, acteur.userId, 'report_suggestion_decision', 'case', caseId, {
        case_id: caseId,
        decision,
        decidees: appliquees.length,
        ajouts: appliquees.filter((s) => s.type === 'ajout').length,
        retraits: appliquees.filter((s) => s.type === 'retrait').length,
        ids: appliquees.map((s) => s.id),
        log_seq: ctx.logSeq,
      }, acteur.ip ?? null);
    }) as ApresJournal,
  };

  const update = await editerAudite(pool, caseId, options, (doc) => {
    const tous = passagesDe(doc);
    const regroupees = new Map(regrouper(tous)!.map((s) => [s.id, s]));
    for (const id of cibles) {
      const s = regroupees.get(id);
      if (!s) throw introuvable();
      if (s.ambigue) throw ambigue();
      if (minuscule(s.auteur) === acteurId) throw refusDecision();
    }
    const ensemble = new Set(cibles);
    const passages = tous.filter((p) => ensemble.has(p.id));
    appliquees = cibles.map((id) => regroupees.get(id)!);
    options.carAjoutesAcceptes = caracteresAcceptes(passages, decision);
    appliquerDecision(passages, decision);
  });
  if (update.length > 0 && params.surUpdate) params.surUpdate(update);
  return retour(appliquees.length);
}

export async function journalDecisions(db: Queryable, caseId: string, limite: number = JOURNAL_DECISIONS_MAX): Promise<any[]> {
  const plafond = Math.min(Math.max(1, Math.trunc(limite)), JOURNAL_DECISIONS_MAX);
  const { rows } = await db.query(
    `SELECT * FROM (
       SELECT d.id, d.suggestion_id, d.type, d.auteur_id, d.decideur_id, d.decision, d.extrait, d.section, d.log_seq, d.created_at,
              COALESCE(a.full_name, a.username) AS auteur_nom, COALESCE(u.full_name, u.username) AS decideur_nom
         FROM report_suggestion_decisions d
         LEFT JOIN users a ON a.id = d.auteur_id
         LEFT JOIN users u ON u.id = d.decideur_id
        WHERE d.case_id = $1
        ORDER BY d.id DESC
        LIMIT ${plafond}
     ) recentes ORDER BY id ASC`,
    [String(caseId).toLowerCase()],
  );
  return rows;
}
