import type { Queryable } from './reportHistoryStore';

const { utilisateursAvecAcces } = require('../middleware/caseAccess');

export const MENTIONS_MAX = 20;
export const PERSONNES_MAX = 20;
export const RECHERCHE_MAX = 80;
export const NOTIFICATIONS_PAR_DESTINATAIRE_MAX = 20;
export const NOTIFICATIONS_GLOBAL_PAR_DESTINATAIRE_MAX = 100;
export const FENETRE_NOTIFICATIONS_MS = 60 * 60 * 1000;
export const TITRE_MENTION = 'Mention dans un commentaire du rapport';

const JETON_RE = /<@([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})>/g;

export type Notifier = (input: {
  userIds: string[];
  caseId: string;
  type: string;
  title: string;
  link: string;
  payload: Record<string, unknown>;
  dedupeKey: string;
  actorId: string;
}) => Promise<unknown>;

export interface JournalMentions { error: (...a: any[]) => unknown }

export interface Personne { id: string; nom: string; username: string }

export function extraireMentionsPersonnes(corps: string): string[] {
  const vus = new Set<string>();
  if (typeof corps !== 'string') return [];
  for (const m of corps.matchAll(JETON_RE)) vus.add(m[1]);
  return Array.from(vus);
}

export async function personnesAvecAcces(db: Queryable, caseId: string, ids: string[]): Promise<Set<string>> {
  if (ids.length === 0) return new Set();
  const { rows } = await db.query(
    `SELECT u.id FROM users u
      WHERE u.id = ANY($2::uuid[]) AND u.is_active = TRUE AND u.deleted_at IS NULL
        AND ${utilisateursAvecAcces('$1', 'u')}`,
    [caseId, ids],
  );
  return new Set(rows.map((r: { id: string }) => String(r.id).toLowerCase()));
}

export function echapperLike(q: string): string {
  return q.replace(/[\\%_]/g, (c) => `\\${c}`);
}

export async function listerPersonnes(db: Queryable, caseId: string, q: string): Promise<Personne[]> {
  const motif = `%${echapperLike(q.trim().toLowerCase())}%`;
  const { rows } = await db.query(
    `SELECT u.id, u.full_name, u.username FROM users u
      WHERE u.is_active = TRUE AND u.deleted_at IS NULL
        AND ${utilisateursAvecAcces('$1', 'u')}
        AND (lower(COALESCE(u.full_name, '')) LIKE $2 OR lower(u.username) LIKE $2)
      ORDER BY COALESCE(NULLIF(u.full_name, ''), u.username), u.id
      LIMIT ${PERSONNES_MAX}`,
    [caseId, motif],
  );
  return rows.map((u: { id: string; full_name: string | null; username: string }) => ({
    id: u.id,
    nom: u.full_name && u.full_name.trim() ? u.full_name : u.username,
    username: u.username,
  }));
}

export const IDS_MAX = 50;
const UUID_STRICT_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function analyserIds(brut: unknown): string[] | null {
  if (typeof brut !== 'string' || brut.length === 0) return null;
  const morceaux = brut.split(',');
  if (morceaux.length > IDS_MAX) return null;
  const vus = new Set<string>();
  for (const m of morceaux) {
    if (!UUID_STRICT_RE.test(m)) return null;
    vus.add(m.toLowerCase());
  }
  return Array.from(vus);
}

export async function personnesParIds(db: Queryable, caseId: string, ids: string[]): Promise<Personne[]> {
  if (ids.length === 0 || ids.length > IDS_MAX) return [];
  const { rows } = await db.query(
    `SELECT u.id, u.full_name, u.username FROM users u
      WHERE u.id = ANY($2::uuid[]) AND u.is_active = TRUE AND u.deleted_at IS NULL
        AND ${utilisateursAvecAcces('$1', 'u')}
      ORDER BY COALESCE(NULLIF(u.full_name, ''), u.username), u.id`,
    [caseId, ids],
  );
  return rows.map((u: { id: string; full_name: string | null; username: string }) => ({
    id: u.id,
    nom: u.full_name && u.full_name.trim() ? u.full_name : u.username,
    username: u.username,
  }));
}

export function lienFil(caseId: string, filId: string): string {
  return `/cases/${caseId}/evidence?rapport=1&fil=${filId}`;
}

const notificationsRecentes = new Map<string, number[]>();

export function reinitialiserPlafondMentions(): void {
  notificationsRecentes.clear();
}

function recentes(cle: string, maintenant: number): number[] {
  return (notificationsRecentes.get(cle) ?? []).filter((t) => t > maintenant - FENETRE_NOTIFICATIONS_MS);
}

function reserverNotifications(caseId: string, auteurId: string, ids: string[], maintenant: number): string[] {
  if (notificationsRecentes.size > 5000) {
    for (const [cle, instants] of notificationsRecentes) {
      const restants = instants.filter((t) => t > maintenant - FENETRE_NOTIFICATIONS_MS);
      if (restants.length === 0) notificationsRecentes.delete(cle);
      else notificationsRecentes.set(cle, restants);
    }
  }
  const retenus: string[] = [];
  const dossier = caseId.toLowerCase();
  for (const id of ids) {
    const destinataire = id.toLowerCase();
    const cleAuteur = `a:${dossier}:${auteurId.toLowerCase()}:${destinataire}`;
    const cleGlobale = `g:${dossier}:${destinataire}`;
    const parAuteur = recentes(cleAuteur, maintenant);
    const global = recentes(cleGlobale, maintenant);
    if (parAuteur.length >= NOTIFICATIONS_PAR_DESTINATAIRE_MAX || global.length >= NOTIFICATIONS_GLOBAL_PAR_DESTINATAIRE_MAX) {
      notificationsRecentes.set(cleAuteur, parAuteur);
      notificationsRecentes.set(cleGlobale, global);
      continue;
    }
    parAuteur.push(maintenant);
    global.push(maintenant);
    notificationsRecentes.set(cleAuteur, parAuteur);
    notificationsRecentes.set(cleGlobale, global);
    retenus.push(id);
  }
  return retenus;
}

export async function notifierMentions(
  notifier: Notifier,
  journal: JournalMentions | undefined,
  args: { caseId: string; filId: string; commentaireId: string; auteurId: string; ids: string[]; maintenant?: number },
): Promise<void> {
  const auteur = args.auteurId.toLowerCase();
  const candidats = args.ids.filter((id) => id.toLowerCase() !== auteur);
  if (candidats.length === 0) return;
  const destinataires = reserverNotifications(args.caseId, args.auteurId, candidats, args.maintenant ?? Date.now());
  if (destinataires.length === 0) return;
  try {
    await notifier({
      userIds: destinataires,
      caseId: args.caseId,
      type: 'mention',
      title: TITRE_MENTION,
      link: lienFil(args.caseId, args.filId),
      payload: { kind: 'report_commentaire_mention', params: { filId: args.filId, auteurId: args.auteurId } },
      dedupeKey: `rpt-cmt-mention:${args.filId}:${args.commentaireId}`,
      actorId: args.auteurId,
    });
  } catch (err: any) {
    try {
      const sortie: JournalMentions = journal ?? require('../config/logger').default;
      sortie.error(`[report-commentaires] notification de mention en echec (${err && err.code ? err.code : 'sans code'})`);
    } catch { void 0; }
  }
}
