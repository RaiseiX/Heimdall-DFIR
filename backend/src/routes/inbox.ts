import { Router, Request, Response } from 'express';

const rateLimit = require('express-rate-limit');
const { pool } = require('../config/database');
const { authenticate } = require('../middleware/auth');
const { caseListFilter } = require('../middleware/caseAccess');
const logger = require('../config/logger').default;

const router = Router();

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const CURSOR_TS_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/;
const CONTROL_RE = new RegExp('[\\u0000-\\u001f\\u007f-\\u009f\\u2028\\u2029]', 'g');
const STATUSES = ['unread', 'all', 'archived'];
const DEFAULT_LIMIT = 30;
const MAX_CURSOR_LENGTH = 200;

const limiter = rateLimit({
  windowMs: 60 * 1000,
  max: Number(process.env.INBOX_RATE_LIMIT_MAX || 300),
  keyGenerator: (req: any) => String(req.user.id),
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: { error: 'Trop de requêtes' },
});

router.use(authenticate, limiter);

const STATUS_SQL: Record<string, string> = {
  unread: 'n.read = FALSE AND n.archived_at IS NULL',
  all: 'n.archived_at IS NULL',
  archived: 'n.archived_at IS NOT NULL',
};

const COLUMNS = `n.id, n.type, n.title, n.body, n.link, n.severity, n.case_id, n.read, n.read_at, n.archived_at, n.created_at,
  CASE WHEN jsonb_typeof(n.payload->'message') = 'string' THEN n.payload->>'message' END AS legacy_message,
  CASE WHEN jsonb_typeof(n.payload) = 'object' THEN n.payload END AS payload`;

class BadRequest extends Error {}

function uid(req: Request): string {
  return (req as any).user.id;
}

function scope(req: Request): { sql: string; params: any[] } {
  const f = caseListFilter((req as any).user, 'c', 2);
  return {
    sql: `n.user_id = $1 AND (n.case_id IS NULL OR EXISTS (SELECT 1 FROM cases c WHERE c.id = n.case_id${f.sql}))`,
    params: [uid(req), ...f.params],
  };
}

function fail(res: Response, err: any): Response {
  if (err instanceof BadRequest) return res.status(400).json({ error: err.message });
  if (err && err.code === '23505') return res.status(409).json({ error: 'Conflit' });
  logger.error(`inbox: internal error (${err && err.code ? err.code : 'no code'})`);
  return res.status(500).json({ error: 'Erreur interne' });
}

const PAYLOAD_KINDS: Record<string, string[]> = {
  report_commentaire_mention: ['filId', 'auteurId'],
};

function sanitizePayload(raw: any): { kind: string; params: Record<string, string> } | null {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const kind = raw.kind;
  if (typeof kind !== 'string' || !Object.prototype.hasOwnProperty.call(PAYLOAD_KINDS, kind)) return null;
  const src = raw.params;
  if (src === null || typeof src !== 'object' || Array.isArray(src)) return null;
  const params: Record<string, string> = {};
  for (const key of PAYLOAD_KINDS[kind]) {
    const v = Object.prototype.hasOwnProperty.call(src, key) ? src[key] : undefined;
    if (typeof v !== 'string' || !UUID_RE.test(v)) return null;
    params[key] = v.toLowerCase();
  }
  return { kind, params };
}

function toNotification(row: any) {
  let title: string | null = row.title ?? null;
  if (title === null && typeof row.legacy_message === 'string') {
    const t = row.legacy_message.replace(CONTROL_RE, '').slice(0, 160);
    title = t.length ? t : null;
  }
  const iso = (d: any) => (d instanceof Date ? d.toISOString() : d ?? null);
  return {
    id: row.id,
    type: row.type,
    title,
    body: row.body ?? null,
    link: row.link ?? null,
    severity: row.severity,
    case_id: row.case_id ?? null,
    read: row.read === true,
    read_at: iso(row.read_at),
    archived: row.archived_at !== null && row.archived_at !== undefined,
    created_at: iso(row.created_at),
    payload: row.payload === undefined ? undefined : sanitizePayload(row.payload),
  };
}

function parseLimit(raw: unknown): number {
  if (raw === undefined) return DEFAULT_LIMIT;
  if (typeof raw !== 'string' || !/^\d{1,3}$/.test(raw)) throw new BadRequest('limit invalide');
  const n = Number(raw);
  if (n < 1 || n > 100) throw new BadRequest('limit invalide');
  return n;
}

function parseStatus(raw: unknown): string {
  if (raw === undefined) return 'unread';
  if (typeof raw !== 'string' || !STATUSES.includes(raw)) throw new BadRequest('status invalide');
  return raw;
}

function parseCursor(raw: unknown): { ts: string; id: string } | null {
  if (raw === undefined) return null;
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > MAX_CURSOR_LENGTH || !/^[A-Za-z0-9_-]+$/.test(raw)) {
    throw new BadRequest('curseur invalide');
  }
  const parts = Buffer.from(raw, 'base64url').toString('utf8').split('|');
  if (parts.length !== 2 || !CURSOR_TS_RE.test(parts[0]) || !UUID_RE.test(parts[1])) {
    throw new BadRequest('curseur invalide');
  }
  return { ts: parts[0], id: parts[1].toLowerCase() };
}

function parseId(req: Request): string {
  const id = req.params.id;
  if (typeof id !== 'string' || !UUID_RE.test(id)) throw new BadRequest('identifiant invalide');
  return id.toLowerCase();
}

router.get('/notifications', async (req: Request, res: Response) => {
  try {
    const status = parseStatus(req.query.status);
    const limit = parseLimit(req.query.limit);
    const cursor = parseCursor(req.query.before);
    const s = scope(req);
    const params = [...s.params];
    let cursorSql = '';
    if (cursor) {
      params.push(cursor.ts, cursor.id);
      cursorSql = ` AND (n.created_at, n.id) < ($${params.length - 1}::timestamptz, $${params.length}::uuid)`;
    }
    params.push(limit + 1);
    const list = await pool.query(
      `SELECT ${COLUMNS},
              to_char(n.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_cursor
         FROM case_notifications n
        WHERE ${s.sql} AND ${STATUS_SQL[status]}${cursorSql}
        ORDER BY n.created_at DESC, n.id DESC
        LIMIT $${params.length}`,
      params,
    );
    const cnt = await pool.query(
      `SELECT COUNT(*)::int AS n FROM case_notifications n WHERE ${s.sql} AND ${STATUS_SQL.unread}`,
      s.params,
    );
    const rows: any[] = list.rows || [];
    const page = rows.slice(0, limit);
    let nextCursor: string | null = null;
    if (rows.length > limit && page.length > 0) {
      const last = page[page.length - 1];
      nextCursor = Buffer.from(`${last.created_cursor}|${last.id}`, 'utf8').toString('base64url');
    }
    return res.json({
      notifications: page.map(toNotification),
      unread_count: cnt.rows[0] ? Number(cnt.rows[0].n) : 0,
      next_cursor: nextCursor,
    });
  } catch (err) {
    return fail(res, err);
  }
});

router.get('/unread-count', async (req: Request, res: Response) => {
  try {
    const s = scope(req);
    const cnt = await pool.query(
      `SELECT COUNT(*)::int AS n FROM case_notifications n WHERE ${s.sql} AND ${STATUS_SQL.unread}`,
      s.params,
    );
    return res.json({ unread_count: cnt.rows[0] ? Number(cnt.rows[0].n) : 0 });
  } catch (err) {
    return fail(res, err);
  }
});

router.post('/notifications/read-all', async (req: Request, res: Response) => {
  try {
    const body = (req as any).body && typeof (req as any).body === 'object' ? (req as any).body : {};
    const s = scope(req);
    const params = [...s.params];
    let caseSql = '';
    if (body.case_id !== undefined && body.case_id !== null) {
      if (typeof body.case_id !== 'string' || !UUID_RE.test(body.case_id)) throw new BadRequest('case_id invalide');
      params.push(body.case_id.toLowerCase());
      caseSql = ` AND n.case_id = $${params.length}`;
    }
    const r = await pool.query(
      `UPDATE case_notifications n
          SET read = TRUE, read_at = NOW()
        WHERE ${s.sql} AND ${STATUS_SQL.unread}${caseSql}`,
      params,
    );
    return res.json({ updated: r.rowCount || 0 });
  } catch (err) {
    return fail(res, err);
  }
});

const ACTIONS: Record<string, string> = {
  read: `read = TRUE, read_at = CASE WHEN n.read THEN COALESCE(n.read_at, NOW()) ELSE NOW() END`,
  unread: `read = FALSE, read_at = NULL`,
  archive: `archived_at = COALESCE(n.archived_at, NOW()), read = TRUE, read_at = CASE WHEN n.read THEN COALESCE(n.read_at, NOW()) ELSE NOW() END`,
  unarchive: `archived_at = NULL`,
};

for (const action of Object.keys(ACTIONS)) {
  router.post(`/notifications/:id/${action}`, async (req: Request, res: Response) => {
    try {
      const id = parseId(req);
      const s = scope(req);
      const params = [...s.params, id];
      const r = await pool.query(
        `UPDATE case_notifications n
            SET ${ACTIONS[action]}
          WHERE ${s.sql} AND n.id = $${params.length}
          RETURNING ${COLUMNS}`,
        params,
      );
      if (!r.rows || r.rows.length === 0) return res.status(404).json({ error: 'Notification introuvable' });
      return res.json({ notification: toNotification(r.rows[0]) });
    } catch (err) {
      return fail(res, err);
    }
  });
}

export = router;
