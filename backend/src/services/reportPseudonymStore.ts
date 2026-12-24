import crypto from 'crypto';
import type { Pool, PoolClient } from 'pg';
import { valeursDuDossier } from './reportMentionsRecherche';
import { TERM_MAX, createReplacer, normalizeTerm, pseudonymLabel, type PseudonymEntry } from './reportPseudonyms';

export const PEOPLE_MAX = 200;
export const TERMS_PER_PERSON_MAX = 20;
export const TABLE_CHARS_MAX = 50_000;
const SUGGESTIONS_MAX = 20;
const DISMISSALS_MAX = 5000;
const SUGGESTION_LENGTH_MAX = 256;
const SID_RE = /S-1-\d+(?:-\d+){1,15}/gi;
const USER_SID_RE = /^S-1-(?:5-21-\d+-\d+-\d+-\d{4,}|12-1(?:-\d+)+)$/i;
const BUILT_IN_DOMAIN_RE = /^(nt authority|autorite nt|autorité nt|nt-autorität|nt service|builtin|window manager|font driver host)$/iu;
// Windows writes these names in the language of the machine.
const BUILT_IN_ACCOUNT_RE = /(\$|^(system|système|local service|service local|network service|service réseau|anonymous logon|(dwm|umfd)-\d+|root|nobody|administrat(or|eur)|guest|invité|default|defaultaccount|defaultuser\d*|public|wdagutilityaccount|krbtgt|-))$/iu;
const KINDS = new Set(['name', 'account', 'email', 'sid', 'other']);
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export interface TermInput { kind: string; term: string }
export interface PersonTerm extends TermInput { id: string }
export interface Person { id: string; label: string; terms: PersonTerm[] }
export interface PseudonymTable { people: Person[]; entries: PseudonymEntry[]; digest: string }
type Audit = (client: PoolClient, action: string, details: Record<string, unknown>) => Promise<unknown>;
interface Actor { userId: string; audit: Audit }

export class PseudonymError extends Error {
  constructor(readonly status: number, readonly code: string, message: string) {
    super(message);
  }
}

const notFound = () => new PseudonymError(404, 'pseudonym_not_found', 'Pseudonyme introuvable');
const requireUuid = (id: string) => { if (!UUID_RE.test(id)) throw notFound(); };

function parseTerm(input: unknown): TermInput & { normalized: string } {
  const invalid = () => new PseudonymError(400, 'pseudonym_invalid', 'Terme invalide');
  if (input === null || typeof input !== 'object' || Array.isArray(input)) throw invalid();
  const { kind, term, ...rest } = input as Record<string, unknown>;
  if (Object.keys(rest).length || typeof kind !== 'string' || !KINDS.has(kind)) throw invalid();
  if (typeof term !== 'string' || term.length > TERM_MAX || /\p{Cc}/u.test(term)) throw invalid();
  const normalized = normalizeTerm(term);
  if (normalized.length < 2 || normalized.length > 1000 || !/[\p{L}\p{N}]/u.test(normalized)) throw invalid();
  // Such a term would match the labels themselves.
  if (/^utilisateur(?![\p{L}\p{N}])/u.test(normalized)) throw invalid();
  return { kind, term: term.trim(), normalized };
}

async function inTransaction<T>(pool: Pool, caseId: string, work: (client: PoolClient) => Promise<T>): Promise<T> {
  const client = await pool.connect();
  let failure: Error | undefined;
  try {
    await client.query('BEGIN');
    await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', [`report_pseudonyms:${caseId}`]);
    const result = await work(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK').catch((e: Error) => { failure = e; });
    if ((err as { code?: string }).code === '23505') {
      throw new PseudonymError(409, 'pseudonym_term_taken', 'Ce terme est déjà dans la table');
    }
    throw err;
  } finally {
    client.release(failure);
  }
}

async function insertTerm(client: PoolClient, caseId: string, personId: string, userId: string, input: ReturnType<typeof parseTerm>): Promise<PersonTerm> {
  // Checked before the insert, because a unique violation would write the name to the database log.
  const { rows: [used] } = await client.query(
    `SELECT COALESCE(SUM(char_length(normalized)), 0)::int AS chars, COALESCE(BOOL_OR(normalized = $2), false) AS taken
       FROM report_pseudonym_terms WHERE case_id = $1 AND removed_at IS NULL`,
    [caseId, input.normalized],
  );
  if (used.taken) throw new PseudonymError(409, 'pseudonym_term_taken', 'Ce terme est déjà dans la table');
  if (used.chars + input.normalized.length > TABLE_CHARS_MAX) throw new PseudonymError(409, 'pseudonym_limit', 'Table des pseudonymes pleine');
  const { rows } = await client.query(
    'INSERT INTO report_pseudonym_terms (pseudonym_id, case_id, kind, term, normalized, created_by) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id',
    [personId, caseId, input.kind, input.term, input.normalized, userId],
  );
  return { id: rows[0].id, kind: input.kind, term: input.term };
}

export async function readTable(db: Pool | PoolClient, caseId: string): Promise<PseudonymTable> {
  const { rows } = await db.query(
    `SELECT p.id, p.position, t.id AS term_id, t.kind, t.term
       FROM report_pseudonyms p
       LEFT JOIN report_pseudonym_terms t ON t.pseudonym_id = p.id AND t.case_id = p.case_id AND t.removed_at IS NULL
      WHERE p.case_id = $1
      ORDER BY p.position, t.created_at, t.id`,
    [caseId],
  );
  const people = new Map<number, Person>();
  // Terms never change once written, so their ids identify the table without exposing a name.
  const hash = crypto.createHash('sha256');
  for (const row of rows) {
    const person: Person = people.get(row.position) ?? { id: row.id, label: pseudonymLabel(row.position), terms: [] };
    people.set(row.position, person);
    if (row.term_id === null) continue;
    person.terms.push({ id: row.term_id, kind: row.kind, term: row.term });
    hash.update(`${row.position}:${row.term_id}\n`);
  }
  return {
    people: [...people.values()],
    entries: [...people].map(([position, person]) => ({ position, terms: person.terms.map((t) => t.term) })),
    digest: hash.digest('hex'),
  };
}

export async function addPerson(pool: Pool, caseId: string, terms: unknown, { userId, audit }: Actor): Promise<Person> {
  if (!Array.isArray(terms) || terms.length === 0 || terms.length > TERMS_PER_PERSON_MAX) {
    throw new PseudonymError(400, 'pseudonym_invalid', 'Liste de termes invalide');
  }
  const parsed = terms.map(parseTerm);
  return inTransaction(pool, caseId, async (client) => {
    const { rows: [{ next }] } = await client.query(
      'SELECT COALESCE(MAX(position) + 1, 0)::int AS next FROM report_pseudonyms WHERE case_id = $1', [caseId],
    );
    if (next >= PEOPLE_MAX) throw new PseudonymError(409, 'pseudonym_limit', 'Nombre maximal de personnes atteint');
    const { rows: [{ id }] } = await client.query(
      'INSERT INTO report_pseudonyms (case_id, position, created_by) VALUES ($1, $2, $3) RETURNING id', [caseId, next, userId],
    );
    const saved: PersonTerm[] = [];
    for (const term of parsed) saved.push(await insertTerm(client, caseId, id, userId, term));
    await audit(client, 'report_pseudonym_added', { pseudonym_id: id, position: next, terms: saved.length });
    return { id, label: pseudonymLabel(next), terms: saved };
  });
}

export async function addTerm(pool: Pool, caseId: string, personId: string, input: unknown, { userId, audit }: Actor): Promise<PersonTerm> {
  requireUuid(personId);
  const parsed = parseTerm(input);
  return inTransaction(pool, caseId, async (client) => {
    const { rows } = await client.query(
      `SELECT (SELECT count(*)::int FROM report_pseudonym_terms t WHERE t.pseudonym_id = p.id AND t.removed_at IS NULL) AS n
         FROM report_pseudonyms p WHERE p.id = $1 AND p.case_id = $2`,
      [personId, caseId],
    );
    if (rows.length === 0) throw notFound();
    if (rows[0].n >= TERMS_PER_PERSON_MAX) throw new PseudonymError(409, 'pseudonym_limit', 'Nombre maximal de termes atteint');
    const saved = await insertTerm(client, caseId, personId, userId, parsed);
    await audit(client, 'report_pseudonym_term_added', { pseudonym_id: personId, term_id: saved.id, kind: saved.kind });
    return saved;
  });
}

export async function removeTerm(pool: Pool, caseId: string, personId: string, termId: string, { userId, audit }: Actor): Promise<void> {
  requireUuid(personId);
  requireUuid(termId);
  await inTransaction(pool, caseId, async (client) => {
    const { rowCount } = await client.query(
      `UPDATE report_pseudonym_terms SET removed_at = NOW(), removed_by = $4
        WHERE id = $1 AND pseudonym_id = $2 AND case_id = $3 AND removed_at IS NULL`,
      [termId, personId, caseId, userId],
    );
    if (!rowCount) throw notFound();
    await audit(client, 'report_pseudonym_term_removed', { pseudonym_id: personId, term_id: termId });
  });
}

export async function readSummary(db: Pool, caseId: string): Promise<{ people: number; labels: string[] }> {
  const { rows } = await db.query(
    'SELECT DISTINCT p.position FROM report_pseudonyms p JOIN report_pseudonym_terms t ON t.pseudonym_id = p.id AND t.removed_at IS NULL WHERE p.case_id = $1 ORDER BY p.position',
    [caseId],
  );
  const ends = rows.length > 1 ? [rows[0], rows[rows.length - 1]] : rows;
  return { people: rows.length, labels: ends.map((r) => pseudonymLabel(r.position)) };
}

export function suggestedAccounts(values: string[]): string[] {
  const found = new Map<string, string>();
  const keep = (term: string) => {
    const normalized = normalizeTerm(term);
    if (normalized && !found.has(normalized)) found.set(normalized, term);
  };
  for (const value of values) {
    if (value.length > SUGGESTION_LENGTH_MAX || /[\r\n]/.test(value)) continue;
    const sids = value.match(SID_RE) ?? [];
    const userSids = sids.filter((sid) => USER_SID_RE.test(sid));
    if (sids.length === 0 || userSids.length > 0) {
      const parts = value.replace(SID_RE, '').replace('()', '').replace(/^\s*target:/i, '').split('\\').map((p) => p.trim()).filter(Boolean);
      const account = parts[parts.length - 1] ?? '';
      const builtIn = BUILT_IN_ACCOUNT_RE.test(account) || (parts.length > 1 && BUILT_IN_DOMAIN_RE.test(parts[0]));
      if (account && !builtIn) keep(account);
    }
    userSids.forEach(keep);
  }
  return [...found.values()];
}

export async function readSuggestions(pool: Pool, caseId: string): Promise<{ accounts: string[]; more: number; partial: boolean }> {
  const { valeurs, partiel } = await valeursDuDossier(pool, caseId, 'compte');
  const { entries } = await readTable(pool, caseId);
  const { rows } = await pool.query('SELECT normalized FROM report_pseudonym_dismissals WHERE case_id = $1', [caseId]);
  const dismissed = new Set(rows.map((r) => r.normalized));
  const replacer = createReplacer(entries);
  const accounts = suggestedAccounts(valeurs).filter((v) => !replacer.matches(v) && !dismissed.has(normalizeTerm(v)));
  return { accounts: accounts.slice(0, SUGGESTIONS_MAX), more: Math.max(0, accounts.length - SUGGESTIONS_MAX), partial: partiel };
}

export async function dismissTerm(pool: Pool, caseId: string, term: unknown, { userId, audit }: Actor): Promise<void> {
  const normalized = typeof term === 'string' && term.length <= 256 ? normalizeTerm(term) : '';
  if (normalized === '' || normalized.length > 1000) throw new PseudonymError(400, 'pseudonym_invalid', 'Terme invalide');
  await inTransaction(pool, caseId, async (client) => {
    const { rows: [{ n }] } = await client.query('SELECT count(*)::int AS n FROM report_pseudonym_dismissals WHERE case_id = $1', [caseId]);
    if (n >= DISMISSALS_MAX) throw new PseudonymError(409, 'pseudonym_limit', 'Nombre maximal de refus atteint');
    const { rowCount } = await client.query(
      'INSERT INTO report_pseudonym_dismissals (case_id, normalized, dismissed_by) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING', [caseId, normalized, userId],
    );
    if (rowCount) await audit(client, 'report_pseudonym_dismissed', {});
  });
}
