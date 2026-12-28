import * as Y from 'yjs';
import { Pool } from 'pg';
import logger from '../config/logger';
import { contenuCanonique, hashContenu } from './reportCanonique';
import { creerVersion, verrouillerVersions } from './reportHistoryStore';
import type { Queryable } from './reportHistoryStore';
import { resoudreModele } from './reportTemplatesStore';
import { readSectionTitles } from './reportCustomSections';
import { sectionTitleConflicts } from './reportSectionsModele';
import type { SectionTitleConflict } from './reportSectionsModele';
import { freezeApprovalTemplates, hasStaleApprovalTemplates, resolveAudienceTemplate } from './reportAudienceTemplates';
import type { ApprovalAudience } from './reportAudienceTemplates';
import { filterReportDoc } from './reportAudienceFilter';
import { AUDIENCES, TLP_META_KEY, isTlpLevel } from './reportAudienceModel';
import type { TlpLevel } from './reportAudienceModel';
import type { DocRegistry } from './yDocRegistry';
import { compterCommentairesOuverts, compterSuggestions, compterSuggestionsYdoc } from './reportSuggestions';


export type StatutRevue = 'brouillon' | 'en_relecture' | 'approuve' | 'livre';

export const STATUTS_REVUE: readonly StatutRevue[] = ['brouillon', 'en_relecture', 'approuve', 'livre'];
export const MOTIF_REVUE_MAX = 300;
export const MOTIF_MODIFICATION = 'modification_apres_approbation';
export const MOTIF_MODELE = 'modele_change';
const ORIGINES_HUMAINES = "('editeur', 'restauration', 'ia')";
const RETOUR_ESSAIS_CACHE_MS = 5000;

const ELEVES = new Set(['admin', 'team_lead']);

export interface ActeurRevue {
  userId: string | null;
  role?: string | null;
  systeme?: boolean;
  ip?: string | null;
}

export interface RevueEtat {
  case_id?: string;
  statut: StatutRevue;
  demandeur_id: string | null;
  relecteur_id: string | null;
  version_approuvee_id: string | null;
  empreinte_approuvee: string | null;
  template_revision_approuvee: string | null;
  revision: number;
  updated_by?: string | null;
  updated_at?: Date | null;
}

export interface FaitsTransition {
  relecteurId?: string | null;
  relecteurAcces?: boolean;
  relecteurIndependant?: boolean;
  suggestionsEnAttente?: number;
  commentairesOuverts?: number;
  confirmerCommentaires?: boolean;
  exportFinal?: boolean;
  signedPackage?: boolean;
}

export type VerdictTransition = { ok: true } | { ok: false; code: string };

const STATUTS_HTTP: Record<string, [number, string]> = {
  relecteur_requis: [400, 'Un relecteur doit etre designe'],
  relecteur_est_demandeur: [400, 'Le relecteur doit etre different du demandeur'],
  relecteur_sans_acces: [400, 'Le relecteur n a pas acces a ce dossier'],
  relecteur_non_independant: [409, 'Le relecteur a ecrit dans le rapport'],
  acteur_non_autorise: [403, 'Action reservee'],
  transition_interdite: [409, 'Transition interdite'],
  suggestions_en_attente: [409, 'Des suggestions sont en attente'],
  commentaires_a_confirmer: [409, 'Des commentaires restent ouverts'],
  livraison_sans_export_final: [409, 'Aucun export final ne correspond a la version approuvee'],
  delivery_requires_package: [409, 'Aucun paquet signe pour un rapport final de la version approuvee'],
  revue_concurrente: [409, 'La revue a change entre temps'],
  motif_invalide: [400, 'Motif invalide'],
  modifications_non_enregistrees: [409, 'Des modifications ne sont pas encore enregistrees'],
};

export class ErreurRevue extends Error {
  status: number;
  code: string;
  details?: unknown;
  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

function erreurDepuisCode(code: string): ErreurRevue {
  const [status, message] = STATUTS_HTTP[code] ?? [409, code];
  return new ErreurRevue(status, code, message);
}

const refus = (code: string): VerdictTransition => ({ ok: false, code });

export function transitionAutorisee(args: {
  de: StatutRevue;
  vers: StatutRevue;
  acteur: ActeurRevue;
  revue: Pick<RevueEtat, 'demandeur_id' | 'relecteur_id'> & Partial<RevueEtat>;
  independance: FaitsTransition;
}): VerdictTransition {
  const { de, vers, acteur, revue, independance: f } = args;
  const id = acteur.userId;
  const systeme = acteur.systeme === true;
  const eleve = !systeme && ELEVES.has(String(acteur.role));
  const estDemandeur = !systeme && id !== null && id === revue.demandeur_id;
  const estRelecteur = !systeme && id !== null && id === revue.relecteur_id;

  if (de === 'brouillon' && vers === 'en_relecture') {
    if (systeme || id === null) return refus('acteur_non_autorise');
    if (!f.relecteurId) return refus('relecteur_requis');
    if (f.relecteurId === id) return refus('relecteur_est_demandeur');
    if (!f.relecteurAcces) return refus('relecteur_sans_acces');
    if (!f.relecteurIndependant) return refus('relecteur_non_independant');
    return { ok: true };
  }
  if (de === 'en_relecture' && vers === 'brouillon') {
    return estDemandeur || estRelecteur || eleve ? { ok: true } : refus('acteur_non_autorise');
  }
  if (de === 'en_relecture' && vers === 'approuve') {
    if (!estRelecteur) return refus('acteur_non_autorise');
    if (!f.relecteurAcces) return refus('relecteur_sans_acces');
    if (!f.relecteurIndependant) return refus('relecteur_non_independant');
    if ((f.suggestionsEnAttente ?? 0) > 0) return refus('suggestions_en_attente');
    if ((f.commentairesOuverts ?? 0) > 0 && f.confirmerCommentaires !== true) return refus('commentaires_a_confirmer');
    return { ok: true };
  }
  if (de === 'approuve' && vers === 'brouillon') {
    return systeme || estDemandeur || eleve ? { ok: true } : refus('acteur_non_autorise');
  }
  if (de === 'approuve' && vers === 'livre') {
    if (!(estDemandeur || eleve)) return refus('acteur_non_autorise');
    if (f.exportFinal !== true) return refus('livraison_sans_export_final');
    return f.signedPackage === true ? { ok: true } : refus('delivery_requires_package');
  }
  if (de === 'livre' && vers === 'brouillon') {
    return systeme ? { ok: true } : refus('acteur_non_autorise');
  }
  return refus('transition_interdite');
}

export async function relecteurIndependant(db: Queryable, caseId: string, userId: string): Promise<boolean> {
  const { rows } = await db.query(
    `SELECT 1 AS un FROM report_update_log
      WHERE case_id = $1 AND user_id = $2 AND origine IN ${ORIGINES_HUMAINES} AND car_ajoutes > 0
      LIMIT 1`,
    [caseId, userId],
  );
  return rows.length === 0;
}

export async function contributeursHumains(db: Queryable, caseId: string): Promise<Map<string, number>> {
  const { rows } = await db.query(
    `SELECT user_id, SUM(car_ajoutes)::bigint AS caracteres FROM report_update_log
      WHERE case_id = $1 AND user_id IS NOT NULL AND origine IN ${ORIGINES_HUMAINES} AND car_ajoutes > 0
      GROUP BY user_id`,
    [caseId],
  );
  const contributeurs = new Map<string, number>();
  for (const r of rows) contributeurs.set(String(r.user_id), Number(r.caracteres));
  return contributeurs;
}

const COLONNES_REVUE = `case_id, statut, demandeur_id, relecteur_id, version_approuvee_id, empreinte_approuvee,
  template_revision_approuvee, revision, updated_by, updated_at`;

function revueParDefaut(caseId: string): RevueEtat {
  return {
    case_id: caseId, statut: 'brouillon', demandeur_id: null, relecteur_id: null, version_approuvee_id: null,
    empreinte_approuvee: null, template_revision_approuvee: null, revision: 0, updated_by: null, updated_at: null,
  };
}

export async function lireRevue(db: Queryable, caseId: string): Promise<RevueEtat> {
  const { rows } = await db.query(`SELECT ${COLONNES_REVUE} FROM report_revues WHERE case_id = $1`, [caseId]);
  return rows[0] ? rows[0] : revueParDefaut(caseId);
}

export async function journalRevue(db: Queryable, caseId: string): Promise<any[]> {
  const { rows } = await db.query(
    `SELECT id, de, vers, acteur_id, motif, version_id, content_hash, template_revision_id, relecteur_id, details, created_at
       FROM report_revue_transitions WHERE case_id = $1 ORDER BY id ASC`,
    [caseId],
  );
  return rows;
}

export async function relecteurEnRevue(db: Queryable, caseId: string, userId: string): Promise<boolean> {
  const revue = await lireRevue(db, String(caseId).toLowerCase());
  return revue.statut === 'en_relecture'
    && revue.relecteur_id !== null
    && String(revue.relecteur_id).toLowerCase() === String(userId).toLowerCase();
}

export interface EvenementRevue { caseId: string; revision: number }

const ecouteursRevue = new Set<(e: EvenementRevue) => void>();

export function surRevueModifiee(ecouteur: (e: EvenementRevue) => void): () => void {
  ecouteursRevue.add(ecouteur);
  return () => { ecouteursRevue.delete(ecouteur); };
}

export function emettreRevue(e: EvenementRevue): void {
  for (const ecouteur of Array.from(ecouteursRevue)) {
    try { ecouteur(e); } catch (err: any) {
      logger.warn('[reportRevue] listener failed', { caseId: e.caseId, err: err?.message });
    }
  }
}

const cache = new Map<string, { statut: StatutRevue; empreinte: string | null; modele: string | null; versionId: string | null; expire: number }>();

export function viderCacheRevue(caseId?: string): void {
  if (caseId) cache.delete(caseId.toLowerCase());
  else cache.clear();
}

export interface DependancesRevue {
  geler?: (pool: Pool, caseId: string) => Promise<{ ydoc: Uint8Array; logSeq: string; modificationsExclues?: boolean }>;
  compteurs?: (
    db: Queryable,
    caseId: string,
    gele?: { ydoc: Uint8Array },
  ) => Promise<{ suggestionsEnAttente: number; commentairesOuverts: number }>;
  sectionsVides?: (contenu: unknown, ydoc: Uint8Array) => string[];
}

export interface ParametresTransition {
  caseId: string;
  acteur: ActeurRevue;
  vers: StatutRevue;
  relecteurId?: string | null;
  revisionAttendue?: number;
  motif?: string | null;
  confirmerCommentaires?: boolean;
  empreinteCourante?: string;
  modeleCourant?: string | null;
}

function gelerParDefaut(pool: Pool, caseId: string) {
  const { geler } = require('./reportDocRegistry');
  return geler(pool, caseId);
}

async function compteursParDefaut(db: Queryable, caseId: string, gele?: { ydoc: Uint8Array }) {
  return {
    suggestionsEnAttente: gele ? compterSuggestionsYdoc(gele.ydoc) : 0,
    commentairesOuverts: await compterCommentairesOuverts(db, caseId),
  };
}

function sectionsVidesParDefaut(contenu: unknown, ydoc: Uint8Array): string[] {
  const rendu = require('./reportRenduModele');
  if (!rendu.estPersonnalise(contenu)) return [];
  const { brouillonDepuisEtat } = require('./reportBrouillonEtat');
  return rendu.sectionsVides(brouillonDepuisEtat(ydoc), contenu);
}

async function relecteurAccesEtIndependance(db: Queryable, caseId: string, relecteurId: string) {
  const { rows } = await db.query(
    'SELECT id, role FROM users WHERE id = $1 AND is_active = TRUE AND deleted_at IS NULL',
    [relecteurId],
  );
  if (!rows[0]) return { acces: false, independant: false };
  const { canAccessCase } = require('../middleware/caseAccess');
  const acces = (await canAccessCase({ id: rows[0].id, role: rows[0].role }, caseId, db)) === true;
  const independant = await relecteurIndependant(db, caseId, relecteurId);
  return { acces, independant };
}

function reportSettings(ydoc: Uint8Array): { tlp: TlpLevel | null; titles: Record<string, string> } {
  const doc = new Y.Doc();
  try {
    Y.applyUpdate(doc, ydoc);
    const meta = doc.getMap('meta');
    const value = meta.get(TLP_META_KEY);
    return { tlp: isTlpLevel(value) ? value : null, titles: readSectionTitles(meta) };
  } finally {
    doc.destroy();
  }
}

async function checkApprovalTemplates(db: Queryable, caseId: string, ydoc: Uint8Array, deps: DependancesRevue) {
  const emptySections = deps.sectionsVides ?? sectionsVidesParDefaut;
  const full = await resoudreModele(db, caseId);
  const revisions = { full: full.revision_id ?? null } as Record<ApprovalAudience, string>;
  const emptyInFull = emptySections(full.contenu, ydoc);
  const refused: Array<{ audience: ApprovalAudience; sections: string[] }> = emptyInFull.length ? [{ audience: 'full', sections: emptyInFull }] : [];
  const { tlp, titles } = reportSettings(ydoc);
  const conflicts: Array<SectionTitleConflict & { audience: ApprovalAudience }> = [];
  for (const audience of AUDIENCES) {
    const template = await resolveAudienceTemplate(db, caseId, audience);
    revisions[audience] = template.revision_id;
    if (!template.dedicated) continue;
    conflicts.push(...sectionTitleConflicts(full.contenu, template.contenu, titles).map((c) => ({ audience, ...c })));
    const empty = emptySections(template.contenu, filterReportDoc(ydoc, { audience, tlp }).ydoc);
    if (empty.length) refused.push({ audience, sections: empty });
  }
  if (conflicts.length) {
    throw new ErreurRevue(409, 'section_titles_conflict', 'Des modèles donnent des titres différents à la même section', { conflicts });
  }
  if (refused.length) {
    throw new ErreurRevue(409, 'sections_obligatoires_vides', 'Des sections obligatoires sont vides', {
      sections: [...new Set(refused.flatMap((r) => r.sections))],
      ...(refused.some((r) => r.audience !== 'full') ? { audiences: refused } : {}),
    });
  }
  return revisions;
}

export async function exportFinalCorrespondant(db: Queryable, caseId: string, revue: RevueEtat, { packaged = false } = {}): Promise<boolean> {
  if (!revue.empreinte_approuvee) return false;
  const { rows } = await db.query(
    `SELECT 1 AS un FROM report_versions v
      WHERE v.case_id = $1 AND v.nature = 'export' AND v.diffusion = 'finale' AND v.content_hash = $2
        AND (v.template_revision_id IS NOT DISTINCT FROM $3 OR EXISTS (
          SELECT 1 FROM reports r
            JOIN report_approval_templates m
              ON m.version_id = $4 AND m.case_id = v.case_id AND m.audience = r.audience AND m.template_revision_id = r.template_revision_id
           WHERE r.report_version_id = v.id AND r.case_id = v.case_id))
        AND EXISTS (SELECT 1 FROM reports f WHERE f.report_version_id = v.id AND f.case_id = v.case_id AND f.format = 'pdf' AND f.interim_number IS NULL
                      AND (NOT $5::boolean OR (
                        EXISTS (SELECT 1 FROM report_packages p WHERE p.report_id = f.id AND p.case_id = f.case_id)
                        AND f.created_at >= (SELECT MAX(t.created_at) FROM report_revue_transitions t
                                              WHERE t.case_id = f.case_id AND t.version_id = $4 AND t.vers = 'approuve'))))
      LIMIT 1`,
    [caseId, revue.empreinte_approuvee, revue.template_revision_approuvee, revue.version_approuvee_id, packaged],
  );
  return rows.length > 0;
}

export async function appliquerTransition(
  pool: Pool,
  params: ParametresTransition,
  deps: DependancesRevue = {},
): Promise<RevueEtat | null> {
  const caseId = String(params.caseId).toLowerCase();
  const { acteur, vers } = params;
  const systeme = acteur.systeme === true;
  const motif = params.motif === undefined || params.motif === null || params.motif === '' ? null : params.motif;
  if (motif !== null && (typeof motif !== 'string' || [...motif].length > MOTIF_REVUE_MAX)) throw erreurDepuisCode('motif_invalide');
  const geler = deps.geler ?? gelerParDefaut;
  const compteurs = deps.compteurs ?? compteursParDefaut;

  if (vers === 'livre' && !systeme) await verifierCoherenceApprobation(pool, caseId, deps);

  let gele: { ydoc: Uint8Array; logSeq: string; modificationsExclues?: boolean } | null = null;
  if (vers === 'approuve' && !systeme) {
    const obtenu = await geler(pool, caseId);
    if (obtenu.modificationsExclues === true) throw erreurDepuisCode('modifications_non_enregistrees');
    gele = obtenu;
  }

  const client = await pool.connect();
  let resultat: RevueEtat | null = null;
  let valide = false;
  try {
    await client.query('BEGIN');
    await verrouillerVersions(client, caseId);
    await client.query(
      "INSERT INTO report_revues (case_id, statut) VALUES ($1, 'brouillon') ON CONFLICT (case_id) DO NOTHING",
      [caseId],
    );
    const lue = await client.query(`SELECT ${COLONNES_REVUE} FROM report_revues WHERE case_id = $1 FOR UPDATE`, [caseId]);
    const revue: RevueEtat = lue.rows[0];

    if (systeme && (params.empreinteCourante !== undefined || params.modeleCourant !== undefined)) {
      const approuvee = revue.statut === 'approuve' || revue.statut === 'livre';
      const memeEmpreinte = params.empreinteCourante === undefined || revue.empreinte_approuvee === params.empreinteCourante;
      let memeModele = params.modeleCourant === undefined || (revue.template_revision_approuvee ?? null) === params.modeleCourant;
      if (approuvee && memeEmpreinte && memeModele && params.modeleCourant !== undefined) {
        memeModele = !(await hasStaleApprovalTemplates(client, caseId, revue.version_approuvee_id));
      }
      if (!approuvee || (memeEmpreinte && memeModele)) {
        await client.query('ROLLBACK');
        return null;
      }
    }
    if (!systeme && params.revisionAttendue !== revue.revision) throw erreurDepuisCode('revue_concurrente');

    const faits: FaitsTransition = { confirmerCommentaires: params.confirmerCommentaires === true };
    if (vers === 'en_relecture' && params.relecteurId) {
      faits.relecteurId = params.relecteurId;
      if (params.relecteurId !== acteur.userId) {
        const r = await relecteurAccesEtIndependance(client, caseId, params.relecteurId);
        faits.relecteurAcces = r.acces;
        faits.relecteurIndependant = r.independant;
      }
    }
    if (vers === 'approuve' && revue.statut === 'en_relecture' && revue.relecteur_id) {
      faits.relecteurId = revue.relecteur_id;
      if (revue.relecteur_id === acteur.userId) {
        const r = await relecteurAccesEtIndependance(client, caseId, revue.relecteur_id);
        faits.relecteurAcces = r.acces;
        faits.relecteurIndependant = r.independant;
        Object.assign(faits, await compteurs(client, caseId, gele ?? undefined));
      }
    }
    if (vers === 'livre' && revue.statut === 'approuve') {
      faits.exportFinal = await exportFinalCorrespondant(client, caseId, revue);
      faits.signedPackage = faits.exportFinal && await exportFinalCorrespondant(client, caseId, revue, { packaged: true });
    }

    const verdict = transitionAutorisee({ de: revue.statut, vers, acteur, revue, independance: faits });
    if (!verdict.ok) throw erreurDepuisCode(verdict.code);

    let demandeur = revue.demandeur_id;
    let relecteur = revue.relecteur_id;
    let versionId = revue.version_approuvee_id;
    let empreinte = revue.empreinte_approuvee;
    let modele = revue.template_revision_approuvee;
    if (vers === 'en_relecture') {
      demandeur = acteur.userId;
      relecteur = params.relecteurId ?? null;
      versionId = null;
      empreinte = null;
      modele = null;
    } else if (vers === 'approuve') {
      const fige = gele;
      if (!fige) throw erreurDepuisCode('revue_concurrente');
      const revisions = await checkApprovalTemplates(client, caseId, fige.ydoc, deps);
      modele = revisions.full;
      const version = await creerVersion(client, caseId, {
        nature: 'approbation',
        createdBy: acteur.userId,
        logSeq: fige.logSeq,
        ydoc: fige.ydoc,
        ip: acteur.ip ?? null,
        sansQuota: true,
        templateRevisionId: modele,
      });
      versionId = version.id;
      empreinte = version.content_hash;
      await freezeApprovalTemplates(client, { caseId, versionId: version.id, revisions });
    } else if (vers === 'brouillon') {
      demandeur = null;
      relecteur = null;
      versionId = null;
      empreinte = null;
      modele = null;
    }

    const maj = await client.query(
      `UPDATE report_revues
          SET statut = $2, demandeur_id = $3, relecteur_id = $4, version_approuvee_id = $5, empreinte_approuvee = $6,
              template_revision_approuvee = $7, revision = revision + 1, updated_by = $8, updated_at = NOW()
        WHERE case_id = $1
        RETURNING ${COLONNES_REVUE}`,
      [caseId, vers, demandeur, relecteur, versionId, empreinte, modele, acteur.userId],
    );
    resultat = maj.rows[0];

    const versionTracee = vers === 'brouillon' ? revue.version_approuvee_id : versionId;
    const hashTrace = vers === 'brouillon' ? revue.empreinte_approuvee : empreinte;
    const modeleTrace = vers === 'brouillon' ? revue.template_revision_approuvee : modele;
    const relecteurTrace = vers === 'brouillon' ? revue.relecteur_id : relecteur;
    const details = { systeme, ...(vers === 'approuve' && params.confirmerCommentaires === true ? { commentaires_confirmes: true } : {}) };
    await client.query(
      `INSERT INTO report_revue_transitions
         (case_id, de, vers, acteur_id, motif, version_id, content_hash, template_revision_id, relecteur_id, details)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb)`,
      [caseId, revue.statut, vers, acteur.userId, motif, versionTracee, hashTrace, modeleTrace, relecteurTrace, JSON.stringify(details)],
    );
    const { auditCritical } = require('../middleware/auth');
    await auditCritical(client, acteur.userId, 'report_revue_transition', 'case', caseId, {
      case_id: caseId,
      de: revue.statut,
      vers,
      version_id: versionTracee,
      content_hash: hashTrace,
      template_revision_id: modeleTrace,
      relecteur_id: relecteurTrace,
      motif,
      ...(systeme ? { systeme: true } : {}),
    }, acteur.ip ?? null);
    await client.query('COMMIT');
    valide = true;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally {
    cache.delete(caseId);
    client.release();
  }
  if (!valide || !resultat) return null;
  emettreRevue({ caseId, revision: resultat.revision });
  if (vers === 'approuve') await verifierApresApprobation(pool, caseId, resultat, deps);
  return resultat;
}

async function verifierApresApprobation(pool: Pool, caseId: string, revue: RevueEtat, deps: DependancesRevue): Promise<void> {
  const geler = deps.geler ?? gelerParDefaut;
  try {
    const courant = await geler(pool, caseId);
    const doc = new Y.Doc();
    try {
      Y.applyUpdate(doc, courant.ydoc);
      const hash = hashContenu(contenuCanonique(doc));
      if (hash !== revue.empreinte_approuvee) {
        await appliquerTransition(pool, {
          caseId, acteur: { userId: null, systeme: true }, vers: 'brouillon', motif: MOTIF_MODIFICATION, empreinteCourante: hash,
        }, deps);
      }
    } finally {
      doc.destroy();
    }
  } catch (err: any) {
    logger.warn('[reportRevue] post-approval check failed', { caseId, err: err?.message });
  }
}

export interface VerificationRevue { suggestionsEnAttente: number | null; retourDeclenche: boolean }

export async function verifierCoherenceApprobation(
  pool: Pool,
  caseIdBrut: string,
  deps: DependancesRevue = {},
): Promise<VerificationRevue> {
  const caseId = String(caseIdBrut).toLowerCase();
  const neutre: VerificationRevue = { suggestionsEnAttente: null, retourDeclenche: false };
  try {
    const revue = await lireRevue(pool, caseId);
    if (revue.statut === 'brouillon') return neutre;
    const geler = deps.geler ?? gelerParDefaut;
    const courant = await geler(pool, caseId);
    if (courant.modificationsExclues === true) return neutre;
    const doc = new Y.Doc();
    try {
      Y.applyUpdate(doc, courant.ydoc);
      const suggestionsEnAttente = compterSuggestions(doc);
      if (revue.statut !== 'approuve' && revue.statut !== 'livre') return { suggestionsEnAttente, retourDeclenche: false };
      const hash = hashContenu(contenuCanonique(doc));
      const modele = (await resoudreModele(pool, caseId)).revision_id ?? null;
      const memeEmpreinte = hash === revue.empreinte_approuvee;
      if (memeEmpreinte && modele === (revue.template_revision_approuvee ?? null)
        && !(await hasStaleApprovalTemplates(pool, caseId, revue.version_approuvee_id))) {
        return { suggestionsEnAttente, retourDeclenche: false };
      }
      const resultat = await appliquerTransition(pool, {
        caseId,
        acteur: { userId: null, systeme: true },
        vers: 'brouillon',
        motif: memeEmpreinte ? MOTIF_MODELE : MOTIF_MODIFICATION,
        empreinteCourante: hash,
        modeleCourant: modele,
      }, deps);
      return { suggestionsEnAttente, retourDeclenche: resultat !== null };
    } finally {
      doc.destroy();
    }
  } catch (err: any) {
    logger.error('[reportRevue] approval consistency check failed', { caseId, err: err?.message });
    return neutre;
  }
}

export async function retourAutomatique(
  pool: Pool,
  caseIdBrut: string,
  ctx: { auteur: string | null; doc: Y.Doc },
  deps: DependancesRevue = {},
): Promise<void> {
  const caseId = String(caseIdBrut).toLowerCase();
  const maintenant = Date.now();
  let etat = cache.get(caseId);
  if (!etat || etat.expire <= maintenant) {
    const revue = await lireRevue(pool, caseId);
    etat = {
      statut: revue.statut,
      empreinte: revue.empreinte_approuvee,
      modele: revue.template_revision_approuvee ?? null,
      versionId: revue.version_approuvee_id ?? null,
      expire: maintenant + RETOUR_ESSAIS_CACHE_MS,
    };
    cache.set(caseId, etat);
  }
  if (etat.statut !== 'approuve' && etat.statut !== 'livre') return;
  const hash = hashContenu(contenuCanonique(ctx.doc));
  const modele = (await resoudreModele(pool, caseId)).revision_id ?? null;
  if (hash === etat.empreinte && modele === etat.modele && !(await hasStaleApprovalTemplates(pool, caseId, etat.versionId))) return;
  await appliquerTransition(pool, {
    caseId,
    acteur: { userId: ctx.auteur, systeme: true },
    vers: 'brouillon',
    motif: hash === etat.empreinte ? MOTIF_MODELE : MOTIF_MODIFICATION,
    empreinteCourante: hash,
    modeleCourant: modele,
  }, deps);
}

async function tracerEchecRetour(pool: Pool, caseId: string, err: any): Promise<void> {
  try {
    const { appendAuditRow } = require('./auditChain');
    await appendAuditRow(pool, {
      userId: null,
      action: 'report_revue_retour_echec',
      entityType: 'case',
      entityId: caseId,
      details: { case_id: caseId, erreur: String(err?.code ?? err?.name ?? 'Error') },
      ipAddress: null,
    });
  } catch (errAudit: any) {
    logger.warn('[reportRevue] return-to-draft failure audit failed', { caseId, err: errAudit?.message });
  }
}

export function brancherRetourBrouillon(surDocModifie: DocRegistry['surDocModifie'], deps: DependancesRevue = {}): () => void {
  return surDocModifie(async (pool, id, ctx) => {
    try {
      await retourAutomatique(pool, id, ctx, deps);
    } catch (err: any) {
      const caseId = String(id).toLowerCase();
      cache.delete(caseId);
      logger.error('[reportRevue] automatic return to draft failed', { caseId: id, err: err?.message });
      await tracerEchecRetour(pool, caseId, err);
      throw err;
    }
  });
}

export interface ContexteRevue { suggestionSeule: boolean; demandeurRevue: string | null }

const CONTEXTE_TTL_MS = 5000;
const cacheContexte = new Map<string, { statut: StatutRevue; relecteur: string | null; demandeur: string | null; expire: number }>();

surRevueModifiee((e) => { cacheContexte.delete(String(e.caseId).toLowerCase()); });

export function viderCacheContexteRevue(caseId?: string): void {
  if (caseId) cacheContexte.delete(caseId.toLowerCase());
  else cacheContexte.clear();
}

export async function contexteRevue(pool: Queryable, caseIdBrut: string, userId: string): Promise<ContexteRevue> {
  const caseId = String(caseIdBrut).toLowerCase();
  const maintenant = Date.now();
  let etat = cacheContexte.get(caseId);
  if (!etat || etat.expire <= maintenant) {
    const revue = await lireRevue(pool, caseId);
    etat = {
      statut: revue.statut,
      relecteur: revue.relecteur_id ? String(revue.relecteur_id).toLowerCase() : null,
      demandeur: revue.demandeur_id ? String(revue.demandeur_id).toLowerCase() : null,
      expire: maintenant + CONTEXTE_TTL_MS,
    };
    cacheContexte.set(caseId, etat);
  }
  const id = String(userId).toLowerCase();
  return { suggestionSeule: etat.statut === 'en_relecture' && etat.relecteur !== null && etat.relecteur === id, demandeurRevue: etat.demandeur };
}
