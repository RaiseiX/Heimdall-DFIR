import * as Y from 'yjs';
import type { Pool, PoolClient } from 'pg';
import { CLES_SECTIONS } from './reportDraftMigration';
import { FRAGMENT } from './reportRichText';
import { definirSourceCommentaires } from './reportSuggestions';
import type { Queryable } from './reportHistoryStore';
import { extraireMentionsPersonnes, personnesAvecAcces, notifierMentions, MENTIONS_MAX } from './reportCommentairesMentions';
import type { Notifier, JournalMentions } from './reportCommentairesMentions';

export const FILS_MAX = 2000;
export const REPONSES_MAX = 200;
export const FILS_PAR_AUTEUR_MAX = 500;
export const REPONSES_PAR_AUTEUR_MAX = 1000;
export const CORPS_MAX = 4000;
export const EXTRAIT_MAX = 300;
export const ANCRE_OCTETS_MAX = 256;
const PROFONDEUR_MAX = 64;
const ROLES_ELEVES = new Set(['admin', 'team_lead']);
const BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export class ErreurCommentaire extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message?: string) {
    super(message ?? code);
    this.status = status;
    this.code = code;
  }
}

export type Audit = (db: any, userId: string, action: string, entityType: string, entityId: string, details: Record<string, unknown>, ip?: string) => Promise<unknown>;

export interface ActeurCommentaire { id: string; role?: string | null; ip?: string }

export interface EvenementCommentaires { caseId: string }

const ecouteurs = new Set<(e: EvenementCommentaires) => void>();

export function surCommentairesModifies(ecouteur: (e: EvenementCommentaires) => void): () => void {
  ecouteurs.add(ecouteur);
  return () => { ecouteurs.delete(ecouteur); };
}

export function emettreCommentaires(e: EvenementCommentaires): void {
  for (const ecouteur of Array.from(ecouteurs)) {
    try { ecouteur(e); } catch { void 0; }
  }
}

export function idValide(valeur: unknown): valeur is string {
  return typeof valeur === 'string' && UUID_RE.test(valeur);
}

export function sectionValide(valeur: unknown): valeur is string {
  return typeof valeur === 'string' && (CLES_SECTIONS as string[]).includes(valeur);
}

export function validerCorps(corps: unknown): string {
  if (typeof corps !== 'string') throw new ErreurCommentaire(400, 'corps_invalide');
  const net = corps.trim();
  if (net.length === 0 || net.length > CORPS_MAX) throw new ErreurCommentaire(400, 'corps_invalide');
  return net;
}

function decoderBase64(valeur: unknown): Uint8Array {
  if (typeof valeur !== 'string' || valeur.length === 0 || valeur.length > Math.ceil(ANCRE_OCTETS_MAX / 3) * 4 || !BASE64_RE.test(valeur)) {
    throw new ErreurCommentaire(400, 'ancre_invalide');
  }
  const tampon = Buffer.from(valeur, 'base64');
  if (tampon.length === 0 || tampon.length > ANCRE_OCTETS_MAX || tampon.toString('base64') !== valeur) {
    throw new ErreurCommentaire(400, 'ancre_invalide');
  }
  return new Uint8Array(tampon);
}

function texteDe(noeud: Y.XmlText): string {
  let texte = '';
  for (const op of noeud.toDelta() as Array<{ insert?: unknown }>) {
    texte += typeof op.insert === 'string' ? op.insert : ' ';
  }
  return texte;
}

interface Aplati {
  texte: string;
  textes: Map<unknown, number>;
  debuts: Map<unknown, number[]>;
}

function aplatir(fragment: Y.XmlFragment): Aplati {
  const parts: string[] = [];
  const textes = new Map<unknown, number>();
  const debuts = new Map<unknown, number[]>();
  let position = 0;
  const visiter = (noeud: Y.XmlFragment | Y.XmlElement, profondeur: number): void => {
    const departs: number[] = [];
    if (profondeur <= PROFONDEUR_MAX) {
      for (const enfant of noeud.toArray() as any[]) {
        departs.push(position);
        if (enfant instanceof Y.XmlText) {
          const texte = texteDe(enfant);
          textes.set(enfant, position);
          parts.push(texte, '\n');
          position += texte.length + 1;
        } else if (enfant instanceof Y.XmlElement) {
          visiter(enfant, profondeur + 1);
        }
      }
    }
    departs.push(position);
    debuts.set(noeud, departs);
  };
  visiter(fragment, 0);
  return { texte: parts.join(''), textes, debuts };
}

function dansFragment(type: any, fragment: unknown): boolean {
  let courant = type;
  for (let i = 0; i <= PROFONDEUR_MAX * 2 && courant; i += 1) {
    if (courant === fragment) return true;
    const item = courant._item;
    if (!item) return false;
    courant = item.parent;
  }
  return false;
}

function decalage(aplati: Aplati, abs: { type: any; index: number }): number | null {
  const base = aplati.textes.get(abs.type);
  if (base !== undefined) return base + abs.index;
  const departs = aplati.debuts.get(abs.type);
  if (departs) return departs[Math.min(abs.index, departs.length - 1)] ?? null;
  return null;
}

function normaliser(texte: string): string {
  const net = texte.replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim();
  return Array.from(net).slice(0, EXTRAIT_MAX).join('');
}

export interface Resolution { extrait: string }

export function resoudreAncres(doc: Y.Doc, section: string, debut: Uint8Array, fin: Uint8Array, cache?: Map<string, Aplati>): Resolution | null {
  try {
    const fragment = doc.getXmlFragment(FRAGMENT(section));
    const a = Y.createAbsolutePositionFromRelativePosition(Y.decodeRelativePosition(debut), doc);
    const b = Y.createAbsolutePositionFromRelativePosition(Y.decodeRelativePosition(fin), doc);
    if (!a || !b || !dansFragment(a.type, fragment) || !dansFragment(b.type, fragment)) return null;
    let aplati = cache?.get(section);
    if (!aplati) {
      aplati = aplatir(fragment);
      cache?.set(section, aplati);
    }
    const o1 = decalage(aplati, a);
    const o2 = decalage(aplati, b);
    if (o1 === null || o2 === null || o1 >= o2) return null;
    const extrait = normaliser(aplati.texte.slice(o1, o2));
    return extrait.length > 0 ? { extrait } : null;
  } catch {
    return null;
  }
}

const RELOCATION_MIN = 12;

// Wrapping a paragraph recreates its nodes, which breaks the anchor while the text is unchanged.
function relocatable(doc: Y.Doc, section: string, excerpt: string, cache: Map<string, Aplati>): boolean {
  if (Array.from(excerpt).length < RELOCATION_MIN) return false;
  let flat = cache.get(section);
  if (!flat) {
    flat = aplatir(doc.getXmlFragment(FRAGMENT(section)));
    cache.set(section, flat);
  }
  const text = flat.texte.replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ');
  const first = text.indexOf(excerpt);
  return first !== -1 && text.indexOf(excerpt, first + 1) === -1;
}

export function chargerDoc(ydoc: Uint8Array): Y.Doc {
  const doc = new Y.Doc();
  try {
    Y.applyUpdate(doc, ydoc);
    return doc;
  } catch (err) {
    doc.destroy();
    throw err;
  }
}

export function verifierAncres(ydoc: Uint8Array, section: unknown, debutB64: unknown, finB64: unknown): { section: string; debut: Buffer; fin: Buffer; extrait: string } {
  if (!sectionValide(section)) throw new ErreurCommentaire(400, 'ancre_invalide');
  const debut = decoderBase64(debutB64);
  const fin = decoderBase64(finB64);
  const doc = chargerDoc(ydoc);
  try {
    const resolution = resoudreAncres(doc, section, debut, fin);
    if (!resolution) throw new ErreurCommentaire(400, 'ancre_invalide');
    return { section, debut: Buffer.from(debut), fin: Buffer.from(fin), extrait: resolution.extrait };
  } finally {
    doc.destroy();
  }
}

async function enTransaction<T>(pool: Pick<Pool, 'connect'>, fn: (client: PoolClient) => Promise<T>): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const resultat = await fn(client);
    await client.query('COMMIT');
    return resultat;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally {
    client.release();
  }
}

export async function compterOuverts(db: Queryable, caseId: string): Promise<number> {
  const { rows } = await db.query(
    `SELECT count(*)::int AS n FROM report_commentaires c
      WHERE c.case_id = $1 AND c.parent_id IS NULL
        AND NOT EXISTS (SELECT 1 FROM report_commentaire_evenements e WHERE e.commentaire_id = c.id AND e.type = 'supprime')
        AND COALESCE((SELECT e.type FROM report_commentaire_evenements e
                       WHERE e.commentaire_id = c.id AND e.type IN ('resolu','rouvert') ORDER BY e.id DESC LIMIT 1), 'rouvert') <> 'resolu'`,
    [caseId],
  );
  return Number(rows[0]?.n ?? 0);
}

definirSourceCommentaires(compterOuverts);

interface LigneFil {
  id: string;
  parent_id: string | null;
  section: string;
  ancre_debut: Buffer | null;
  ancre_fin: Buffer | null;
  extrait: string;
  auteur_id: string;
  created_at: Date;
  auteur_nom: string | null;
  corps: string | null;
  nb_corps: number;
  dernier_etat: string | null;
  supprime: boolean;
}

const REQUETE_LECTURE = `
  SELECT c.id, c.parent_id, c.section, c.ancre_debut, c.ancre_fin, c.extrait, c.auteur_id, c.created_at,
         COALESCE(NULLIF(u.full_name, ''), u.username) AS auteur_nom,
         (SELECT e.corps FROM report_commentaire_evenements e WHERE e.commentaire_id = c.id AND e.type = 'corps' ORDER BY e.id DESC LIMIT 1) AS corps,
         (SELECT count(*)::int FROM report_commentaire_evenements e WHERE e.commentaire_id = c.id AND e.type = 'corps') AS nb_corps,
         (SELECT e.type FROM report_commentaire_evenements e WHERE e.commentaire_id = c.id AND e.type IN ('resolu','rouvert') ORDER BY e.id DESC LIMIT 1) AS dernier_etat,
         EXISTS (SELECT 1 FROM report_commentaire_evenements e WHERE e.commentaire_id = c.id AND e.type = 'supprime') AS supprime
    FROM report_commentaires c
    JOIN users u ON u.id = c.auteur_id
   WHERE c.case_id = $1
   ORDER BY c.created_at ASC, c.id ASC`;

export type FiltreResolus = 'tous' | 'ouverts' | 'resolus';

export async function lireFils(db: Queryable, caseId: string, ydoc: Uint8Array, filtre: FiltreResolus = 'tous'): Promise<any[]> {
  const { rows } = await db.query(REQUETE_LECTURE, [caseId]);
  const lignes = rows as LigneFil[];
  const racines = lignes.filter((l) => l.parent_id === null && !l.supprime);
  const reponses = new Map<string, LigneFil[]>();
  for (const l of lignes) {
    if (l.parent_id === null || l.supprime) continue;
    const liste = reponses.get(l.parent_id) ?? [];
    liste.push(l);
    reponses.set(l.parent_id, liste);
  }
  const doc = racines.length > 0 ? chargerDoc(ydoc) : null;
  const cache = new Map<string, Aplati>();
  try {
    const fils: any[] = [];
    for (const r of racines) {
      const resolu = r.dernier_etat === 'resolu';
      if (filtre === 'ouverts' && resolu) continue;
      if (filtre === 'resolus' && !resolu) continue;
      const orphelin = !(doc && r.ancre_debut && r.ancre_fin
        && (resoudreAncres(doc, r.section, new Uint8Array(r.ancre_debut), new Uint8Array(r.ancre_fin), cache) || relocatable(doc, r.section, r.extrait, cache)));
      fils.push({
        id: r.id,
        section: r.section,
        extrait: r.extrait,
        ancre_debut: r.ancre_debut ? Buffer.from(r.ancre_debut).toString('base64') : null,
        ancre_fin: r.ancre_fin ? Buffer.from(r.ancre_fin).toString('base64') : null,
        orphelin,
        resolu,
        auteur: { id: r.auteur_id, nom: r.auteur_nom },
        corps: r.corps,
        modifie: r.nb_corps > 1,
        created_at: r.created_at,
        reponses: (reponses.get(r.id) ?? []).map((p) => ({
          id: p.id,
          auteur: { id: p.auteur_id, nom: p.auteur_nom },
          corps: p.corps,
          modifie: p.nb_corps > 1,
          created_at: p.created_at,
        })),
      });
    }
    return fils;
  } finally {
    if (doc) doc.destroy();
  }
}

export interface Dependances { pool: Pick<Pool, 'connect'>; audit: Audit; notifier?: Notifier; logger?: JournalMentions }

function mentionsDuCorps(corps: string): string[] {
  const ids = extraireMentionsPersonnes(corps);
  if (ids.length > MENTIONS_MAX) throw new ErreurCommentaire(400, 'mention_trop_nombreuses');
  return ids;
}

async function exigerPersonnes(client: PoolClient, caseId: string, ids: string[]): Promise<void> {
  if (ids.length === 0) return;
  const valides = await personnesAvecAcces(client, caseId, ids);
  if (ids.some((id) => !valides.has(id))) throw new ErreurCommentaire(400, 'mention_invalide');
}

async function auditerMentions(deps: Dependances, client: PoolClient, caseId: string, acteur: ActeurCommentaire, filId: string, commentaireId: string, ids: string[]): Promise<void> {
  if (ids.length === 0) return;
  await deps.audit(client, acteur.id, 'report_commentaire_mention', 'case', caseId, {
    case_id: caseId, fil_id: filId, commentaire_id: commentaireId, mentionnes_nombre: ids.length, mentionnes_ids: ids,
  }, acteur.ip);
}

async function notifierApresCommit(deps: Dependances, args: { caseId: string; filId: string; commentaireId: string; auteurId: string; ids: string[] }): Promise<void> {
  if (args.ids.length === 0) return;
  const notifier: Notifier = deps.notifier ?? ((input) => require('./notificationService').notify(input));
  await notifierMentions(notifier, deps.logger, args);
}

function memeId(a: unknown, b: unknown): boolean {
  return a != null && b != null && String(a).toLowerCase() === String(b).toLowerCase();
}

async function verrouillerDossier(client: PoolClient, caseId: string): Promise<void> {
  await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))', [`commentaires:${caseId}`]);
}

async function chargerLigne(client: PoolClient, caseId: string, id: string): Promise<{ id: string; parent_id: string | null; auteur_id: string; supprime: boolean; dernier_etat: string | null }> {
  const { rows } = await client.query(
    `SELECT c.id, c.parent_id, c.auteur_id,
            EXISTS (SELECT 1 FROM report_commentaire_evenements e WHERE e.commentaire_id = c.id AND e.type = 'supprime') AS supprime,
            (SELECT e.type FROM report_commentaire_evenements e WHERE e.commentaire_id = c.id AND e.type IN ('resolu','rouvert') ORDER BY e.id DESC LIMIT 1) AS dernier_etat
       FROM report_commentaires c WHERE c.case_id = $1 AND c.id = $2 FOR UPDATE`,
    [caseId, id],
  );
  const ligne = rows[0];
  if (!ligne || ligne.supprime) throw new ErreurCommentaire(404, 'introuvable');
  return ligne;
}

async function peutResoudre(client: PoolClient, caseId: string, acteur: ActeurCommentaire, auteurFil: string): Promise<boolean> {
  if (memeId(acteur.id, auteurFil) || ROLES_ELEVES.has(String(acteur.role))) return true;
  const { rows } = await client.query('SELECT statut, demandeur_id, relecteur_id FROM report_revues WHERE case_id = $1', [caseId]);
  const revue = rows[0];
  return !!revue && revue.statut === 'en_relecture' && (memeId(acteur.id, revue.demandeur_id) || memeId(acteur.id, revue.relecteur_id));
}

async function ajouterEvenement(client: PoolClient, caseId: string, id: string, type: string, corps: string | null, acteurId: string): Promise<void> {
  await client.query(
    'INSERT INTO report_commentaire_evenements (commentaire_id, case_id, type, corps, acteur_id) VALUES ($1, $2, $3, $4, $5)',
    [id, caseId, type, corps, acteurId],
  );
}

export async function creerFil(
  deps: Dependances,
  args: { caseId: string; acteur: ActeurCommentaire; ydoc: Uint8Array; section: unknown; ancreDebut: unknown; ancreFin: unknown; corps: unknown },
): Promise<{ id: string }> {
  const corps = validerCorps(args.corps);
  const mentions = mentionsDuCorps(corps);
  const ancres = verifierAncres(args.ydoc, args.section, args.ancreDebut, args.ancreFin);
  const { caseId, acteur } = args;
  const resultat = await enTransaction(deps.pool, async (client) => {
    await verrouillerDossier(client, caseId);
    const { rows: compte } = await client.query(
      `SELECT count(*) FILTER (WHERE NOT EXISTS (SELECT 1 FROM report_commentaire_evenements e WHERE e.commentaire_id = c.id AND e.type = 'supprime'))::int AS actifs,
              count(*) FILTER (WHERE c.auteur_id = $2)::int AS crees
         FROM report_commentaires c WHERE c.case_id = $1 AND c.parent_id IS NULL`,
      [caseId, acteur.id],
    );
    if (Number(compte[0]?.actifs ?? 0) >= FILS_MAX) throw new ErreurCommentaire(409, 'trop_de_fils');
    if (Number(compte[0]?.crees ?? 0) >= FILS_PAR_AUTEUR_MAX) throw new ErreurCommentaire(409, 'plafond_auteur');
    const { rows } = await client.query(
      `INSERT INTO report_commentaires (case_id, section, ancre_debut, ancre_fin, extrait, auteur_id)
       VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
      [caseId, ancres.section, ancres.debut, ancres.fin, ancres.extrait, acteur.id],
    );
    const id = rows[0].id as string;
    await exigerPersonnes(client, caseId, mentions);
    await ajouterEvenement(client, caseId, id, 'corps', corps, acteur.id);
    await deps.audit(client, acteur.id, 'report_commentaire_cree', 'case', caseId, {
      case_id: caseId, commentaire_id: id, section: ancres.section, corps_longueur: corps.length, extrait_longueur: ancres.extrait.length,
    }, acteur.ip);
    await auditerMentions(deps, client, caseId, acteur, id, id, mentions);
    return { id };
  });
  emettreCommentaires({ caseId });
  await notifierApresCommit(deps, { caseId, filId: resultat.id, commentaireId: resultat.id, auteurId: acteur.id, ids: mentions });
  return resultat;
}

export async function repondre(
  deps: Dependances,
  args: { caseId: string; acteur: ActeurCommentaire; parentId: string; corps: unknown },
): Promise<{ id: string }> {
  const corps = validerCorps(args.corps);
  const mentions = mentionsDuCorps(corps);
  const { caseId, acteur, parentId } = args;
  const resultat = await enTransaction(deps.pool, async (client) => {
    await verrouillerDossier(client, caseId);
    const parent = await chargerLigne(client, caseId, parentId);
    if (parent.parent_id !== null) throw new ErreurCommentaire(400, 'reponse_a_reponse');
    const { rows: compte } = await client.query(
      `SELECT count(*) FILTER (WHERE c.parent_id = $2 AND NOT EXISTS (SELECT 1 FROM report_commentaire_evenements e WHERE e.commentaire_id = c.id AND e.type = 'supprime'))::int AS actives,
              count(*) FILTER (WHERE c.auteur_id = $3)::int AS ecrites
         FROM report_commentaires c WHERE c.case_id = $1 AND c.parent_id IS NOT NULL`,
      [caseId, parentId, acteur.id],
    );
    if (Number(compte[0]?.actives ?? 0) >= REPONSES_MAX) throw new ErreurCommentaire(409, 'trop_de_reponses');
    if (Number(compte[0]?.ecrites ?? 0) >= REPONSES_PAR_AUTEUR_MAX) throw new ErreurCommentaire(409, 'plafond_auteur');
    const { rows } = await client.query(
      `INSERT INTO report_commentaires (case_id, parent_id, section, extrait, auteur_id)
       SELECT case_id, id, section, extrait, $3 FROM report_commentaires WHERE case_id = $1 AND id = $2 RETURNING id`,
      [caseId, parentId, acteur.id],
    );
    const id = rows[0].id as string;
    await exigerPersonnes(client, caseId, mentions);
    await ajouterEvenement(client, caseId, id, 'corps', corps, acteur.id);
    await deps.audit(client, acteur.id, 'report_commentaire_reponse', 'case', caseId, {
      case_id: caseId, commentaire_id: id, parent_id: parentId, corps_longueur: corps.length,
    }, acteur.ip);
    await auditerMentions(deps, client, caseId, acteur, parentId, id, mentions);
    return { id };
  });
  emettreCommentaires({ caseId });
  await notifierApresCommit(deps, { caseId, filId: parentId, commentaireId: resultat.id, auteurId: acteur.id, ids: mentions });
  return resultat;
}

export async function modifier(
  deps: Dependances,
  args: { caseId: string; acteur: ActeurCommentaire; id: string; corps?: unknown; resolu?: unknown },
): Promise<{ resolu: boolean | null }> {
  const avecCorps = args.corps !== undefined;
  const avecResolu = args.resolu !== undefined;
  if (!avecCorps && !avecResolu) throw new ErreurCommentaire(400, 'modification_vide');
  if (avecResolu && typeof args.resolu !== 'boolean') throw new ErreurCommentaire(400, 'resolu_invalide');
  const corps = avecCorps ? validerCorps(args.corps) : null;
  const mentions = corps !== null ? mentionsDuCorps(corps) : [];
  const { caseId, acteur, id } = args;
  let filId = id;
  let nouvelles: string[] = [];
  let racineSupprimee = false;
  const resultat = await enTransaction(deps.pool, async (client) => {
    const ligne = await chargerLigne(client, caseId, id);
    if (avecCorps && !memeId(ligne.auteur_id, acteur.id)) throw new ErreurCommentaire(403, 'non_auteur');
    if (avecResolu) {
      if (ligne.parent_id !== null) throw new ErreurCommentaire(400, 'reponse_non_resolvable');
      if (!(await peutResoudre(client, caseId, acteur, ligne.auteur_id))) throw new ErreurCommentaire(403, 'non_autorise');
    }
    let resolu: boolean | null = null;
    filId = ligne.parent_id ?? id;
    if (avecCorps && corps !== null) {
      if (mentions.length > 0) {
        const { rows: anciens } = await client.query(
          "SELECT e.corps FROM report_commentaire_evenements e WHERE e.case_id = $1 AND e.commentaire_id = $2 AND e.type = 'corps' ORDER BY e.id",
          [caseId, id],
        );
        const connus = new Set<string>();
        for (const a of anciens as Array<{ corps: string | null }>) {
          for (const m of extraireMentionsPersonnes(a.corps ?? '')) connus.add(m);
        }
        nouvelles = mentions.filter((m) => !connus.has(m));
        await exigerPersonnes(client, caseId, nouvelles);
      }
      if (ligne.parent_id !== null && nouvelles.length > 0) {
        const { rows: racine } = await client.query(
          "SELECT EXISTS (SELECT 1 FROM report_commentaire_evenements e WHERE e.case_id = $1 AND e.commentaire_id = $2 AND e.type = 'supprime') AS supprime",
          [caseId, ligne.parent_id],
        );
        racineSupprimee = racine[0]?.supprime === true;
      }
      await ajouterEvenement(client, caseId, id, 'corps', corps, acteur.id);
      await deps.audit(client, acteur.id, 'report_commentaire_modifie', 'case', caseId, {
        case_id: caseId, commentaire_id: id, corps_longueur: corps.length,
      }, acteur.ip);
      await auditerMentions(deps, client, caseId, acteur, filId, id, nouvelles);
    }
    if (avecResolu) {
      const voulu = args.resolu === true;
      const actuel = ligne.dernier_etat === 'resolu';
      resolu = voulu;
      if (voulu !== actuel) {
        await ajouterEvenement(client, caseId, id, voulu ? 'resolu' : 'rouvert', null, acteur.id);
        await deps.audit(client, acteur.id, voulu ? 'report_commentaire_resolu' : 'report_commentaire_rouvert', 'case', caseId, {
          case_id: caseId, commentaire_id: id,
        }, acteur.ip);
      }
    }
    return { resolu };
  });
  emettreCommentaires({ caseId });
  await notifierApresCommit(deps, { caseId, filId, commentaireId: id, auteurId: acteur.id, ids: racineSupprimee ? [] : nouvelles });
  return resultat;
}

export async function supprimer(
  deps: Dependances,
  args: { caseId: string; acteur: ActeurCommentaire; id: string },
): Promise<void> {
  const { caseId, acteur, id } = args;
  await enTransaction(deps.pool, async (client) => {
    const ligne = await chargerLigne(client, caseId, id);
    if (!memeId(ligne.auteur_id, acteur.id)) throw new ErreurCommentaire(403, 'non_auteur');
    await ajouterEvenement(client, caseId, id, 'supprime', null, acteur.id);
    await deps.audit(client, acteur.id, 'report_commentaire_supprime', 'case', caseId, {
      case_id: caseId, commentaire_id: id, racine: ligne.parent_id === null,
    }, acteur.ip);
  });
  emettreCommentaires({ caseId });
}
