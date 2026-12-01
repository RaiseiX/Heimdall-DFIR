const defaultPool = () => require('../config/database').pool;
const defaultLogger = () => require('../config/logger').default;
const { utilisateursAvecAcces } = require('../middleware/caseAccess');

export const NOTIFICATION_TYPES = [
  'ping',
  'mention',
  'assignment',
  'unassignment',
  'membership_request',
  'membership_decision',
  'evidence_infected',
  'job_done',
  'job_failed',
  'triage_critical',
  'report_ready',
  'system',
] as const;

export const SEVERITIES = ['info', 'warning', 'critical'] as const;

export const MAX_RECIPIENTS = 500;
export const DEFAULT_RETENTION_DAYS = 90;
const MIN_RETENTION_DAYS = 7;
const MAX_RETENTION_DAYS = 3650;
const MAX_PAYLOAD_BYTES = 8192;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const CONTROL_ALL = new RegExp('[\\u0000-\\u001f\\u007f-\\u009f\\u2028\\u2029]', 'g');
const CONTROL_KEEP_LINES = new RegExp('[\\u0000-\\u0008\\u000b\\u000c\\u000e-\\u001f\\u007f-\\u009f\\u2028\\u2029]', 'g');
const CONTROL_TEST = new RegExp('[\\u0000-\\u001f\\u007f-\\u009f\\u2028\\u2029\\s]');

export class NotificationValidationError extends Error {
  code = 'INVALID_NOTIFICATION';
}

export interface NotifyInput {
  userIds: string[];
  caseId?: string | null;
  type: string;
  title: string;
  body?: string | null;
  link?: string | null;
  severity?: string;
  payload?: Record<string, unknown> | null;
  dedupeKey?: string | null;
  actorId?: string | null;
}

export interface NotifyDeps {
  pool?: { query: (sql: string, params?: any[]) => Promise<any> };
  io?: { to: (room: string) => { emit: (event: string, data: unknown) => unknown } } | null;
  logger?: { error: (...a: any[]) => unknown };
}

function invalid(message: string): never {
  throw new NotificationValidationError(message);
}

function cleanTitle(value: unknown): string {
  if (typeof value !== 'string') invalid('title');
  const t = (value as string).replace(CONTROL_ALL, '').trim();
  if (t.length < 1 || t.length > 160) invalid('title');
  return t;
}

function cleanBody(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string') invalid('body');
  const b = (value as string).replace(CONTROL_KEEP_LINES, '');
  if (b.length > 1000) invalid('body');
  return b;
}

function cleanLink(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string') invalid('link');
  const l = value as string;
  if (l.length < 1 || l.length > 300) invalid('link');
  if (!l.startsWith('/') || l.startsWith('//')) invalid('link');
  if (CONTROL_TEST.test(l) || l.includes('\\') || l.includes('://')) invalid('link');
  return l;
}

function cleanPayload(value: unknown): string {
  if (value === undefined || value === null) return '{}';
  if (typeof value !== 'object' || Array.isArray(value)) invalid('payload');
  let json: string;
  try {
    json = JSON.stringify(value);
  } catch {
    return invalid('payload');
  }
  if (typeof json !== 'string' || Buffer.byteLength(json, 'utf8') > MAX_PAYLOAD_BYTES) invalid('payload');
  return json;
}

function cleanUuid(value: unknown, name: string): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string' || !UUID_RE.test(value)) invalid(name);
  return (value as string).toLowerCase();
}

function cleanRecipients(value: unknown): string[] {
  if (!Array.isArray(value)) invalid('userIds');
  const seen = new Set<string>();
  for (const v of value as unknown[]) {
    if (typeof v === 'string' && UUID_RE.test(v)) seen.add(v.toLowerCase());
  }
  if (seen.size > MAX_RECIPIENTS) invalid('userIds');
  return Array.from(seen);
}

export async function notify(input: NotifyInput, deps: NotifyDeps = {}): Promise<{ created: number; skipped: number }> {
  const i: any = input || {};
  if (typeof i.type !== 'string' || !(NOTIFICATION_TYPES as readonly string[]).includes(i.type)) invalid('type');
  const title = cleanTitle(i.title);
  const body = cleanBody(i.body);
  const link = cleanLink(i.link);
  const severity = i.severity === undefined || i.severity === null ? 'info' : i.severity;
  if (typeof severity !== 'string' || !(SEVERITIES as readonly string[]).includes(severity)) invalid('severity');
  const payload = cleanPayload(i.payload);
  let dedupeKey: string | null = null;
  if (i.dedupeKey !== undefined && i.dedupeKey !== null) {
    if (typeof i.dedupeKey !== 'string' || i.dedupeKey.length < 1 || i.dedupeKey.length > 120) invalid('dedupeKey');
    dedupeKey = i.dedupeKey;
  }
  const caseId = cleanUuid(i.caseId, 'caseId');
  const actorId = cleanUuid(i.actorId, 'actorId');
  const userIds = cleanRecipients(i.userIds);
  if (userIds.length === 0) return { created: 0, skipped: 0 };

  const pool = deps.pool || defaultPool();
  const accessFilter = caseId ? `AND ${utilisateursAvecAcces('$2', 'u')}` : '';
  const sql = `
    WITH targets AS (
      SELECT u.id FROM users u
       WHERE u.id = ANY($1::uuid[])
         AND u.is_active = TRUE
         AND u.deleted_at IS NULL
         ${accessFilter}
    )
    INSERT INTO case_notifications (user_id, case_id, type, title, body, link, severity, dedupe_key, payload, actor_id)
    SELECT t.id, $2::uuid, $3, $4, $5, $6, $7, $8, $9::jsonb, $10::uuid FROM targets t
    ON CONFLICT (user_id, dedupe_key)
      WHERE dedupe_key IS NOT NULL AND read = FALSE AND archived_at IS NULL
      DO NOTHING
    RETURNING id, user_id, type, title, severity, case_id, created_at`;

  let rows: any[];
  try {
    const r = await pool.query(sql, [userIds, caseId, i.type, title, body, link, severity, dedupeKey, payload, actorId]);
    rows = (r && r.rows) || [];
  } catch (err: any) {
    const logger = deps.logger || defaultLogger();
    logger.error(`notificationService: insert failed (${err && err.code ? err.code : 'no code'})`);
    throw err;
  }

  const io = deps.io;
  if (io) {
    for (const row of rows) {
      try {
        const createdAt = row.created_at instanceof Date ? row.created_at.toISOString() : row.created_at;
        io.to(`user:${row.user_id}`).emit('inbox:new', {
          id: row.id,
          type: row.type,
          title: row.title,
          severity: row.severity,
          case_id: row.case_id,
          created_at: createdAt,
        });
      } catch {
        continue;
      }
    }
  }

  return { created: rows.length, skipped: userIds.length - rows.length };
}

function boundedDays(value: unknown): number | null {
  const n = typeof value === 'string' && /^\d+$/.test(value.trim()) ? Number(value) : value;
  if (typeof n !== 'number' || !Number.isInteger(n)) return null;
  if (n < MIN_RETENTION_DAYS || n > MAX_RETENTION_DAYS) return null;
  return n;
}

export function retentionDays(env: Record<string, string | undefined> = process.env): number {
  return boundedDays(env.INBOX_RETENTION_DAYS) ?? DEFAULT_RETENTION_DAYS;
}

export async function purgeOldNotifications(
  opts: { days?: unknown } | undefined,
  deps: { pool?: NotifyDeps['pool'] } = {},
): Promise<number> {
  const days = boundedDays(opts ? opts.days : undefined) ?? DEFAULT_RETENTION_DAYS;
  const pool = deps.pool || defaultPool();
  const r = await pool.query(
    `DELETE FROM case_notifications
      WHERE read = TRUE
        AND archived_at IS NOT NULL
        AND archived_at < NOW() - make_interval(days => $1)`,
    [days],
  );
  return (r && r.rowCount) || 0;
}
