import { Pool } from 'pg';
import { AUDIENCES } from './reportAudienceModel';
import type { Audience } from './reportAudienceModel';
import {
  Acteur, AUDIENCE_DEFAULTS_KEY, ErreurModeleStore, Queryable, VERROU_MODELES, enTransaction, requireSelectableTemplate,
  getAudienceDefaults, getLatestRevision, resoudreModele,
} from './reportTemplatesStore';
const { appendAuditRow } = require('./auditChain');

export type ApprovalAudience = 'full' | Audience;
export type AudienceSelection = Partial<Record<Audience, number | null>>;

export interface SelectedTemplate { template_id: number; name: string; archived: boolean }

export async function resolveAudienceTemplate(db: Queryable, caseId: string, audience: Audience | null): Promise<any> {
  if (audience !== null) {
    const choice = (await db.query(
      'SELECT template_id FROM case_report_template_audiences WHERE case_id = $1 AND audience = $2',
      [caseId, audience],
    )).rows[0];
    const fromCase = choice ? await getLatestRevision(db, choice.template_id) : null;
    if (fromCase) return { source: 'affaire', ...fromCase, dedicated: true };
    const defaultId = (await getAudienceDefaults(db))[audience];
    const fromPlatform = defaultId === null ? null : await getLatestRevision(db, defaultId);
    if (fromPlatform) return { source: 'plateforme', ...fromPlatform, dedicated: true };
  }
  return { ...(await resoudreModele(db, caseId)), dedicated: false };
}

export async function getCaseAudienceTemplates(db: Queryable, caseId: string) {
  const own = await db.query('SELECT audience, template_id FROM case_report_template_audiences WHERE case_id = $1', [caseId]);
  const choices = new Map<string, number>(own.rows.map((r: any) => [r.audience, r.template_id]));
  const defaults = await getAudienceDefaults(db);
  const ids = [...choices.values(), ...Object.values(defaults).filter((v) => v !== null)];
  const { rows } = await db.query(
    'SELECT id, name, archive_le IS NOT NULL AS archived FROM report_templates WHERE id = ANY($1::int[])',
    [ids],
  );
  const templates = new Map<number, SelectedTemplate>(rows.map((r: any) => [r.id, { template_id: r.id, name: r.name, archived: r.archived }]));
  const byAudience = (idFor: (a: Audience) => number | null | undefined) => Object.fromEntries(
    AUDIENCES.map((a) => [a, templates.get(idFor(a) as number) ?? null]),
  ) as Record<Audience, SelectedTemplate | null>;
  return { case_id: caseId, audiences: byAudience((a) => choices.get(a)), defaults: byAudience((a) => defaults[a]) };
}

const selectedAudiences = (selection: AudienceSelection): Audience[] => AUDIENCES.filter((a) => selection[a] !== undefined);

export async function setCaseAudienceTemplates(pool: Pool, caseId: string, selection: AudienceSelection, actor: Acteur) {
  return enTransaction(pool, async (c) => {
    const found = await c.query('SELECT id FROM cases WHERE id = $1 FOR UPDATE', [caseId]);
    if (!found.rows[0]) throw new ErreurModeleStore(404, 'dossier_introuvable', 'Dossier introuvable');
    const read = await c.query('SELECT audience, template_id FROM case_report_template_audiences WHERE case_id = $1', [caseId]);
    const current = new Map<string, number>(read.rows.map((r: any) => [r.audience, r.template_id]));
    const before: AudienceSelection = {};
    const after: AudienceSelection = {};
    for (const audience of selectedAudiences(selection)) {
      const id = selection[audience] as number | null;
      before[audience] = current.get(audience) ?? null;
      after[audience] = id;
      if (id === null) {
        await c.query('DELETE FROM case_report_template_audiences WHERE case_id = $1 AND audience = $2', [caseId, audience]);
        continue;
      }
      await requireSelectableTemplate(c, id);
      await c.query(
        `INSERT INTO case_report_template_audiences (case_id, audience, template_id, updated_by) VALUES ($1, $2, $3, $4)
         ON CONFLICT (case_id, audience) DO UPDATE SET template_id = EXCLUDED.template_id, updated_by = EXCLUDED.updated_by, updated_at = NOW()`,
        [caseId, audience, id, actor.userId],
      );
    }
    await appendAuditRow(c, {
      userId: actor.userId,
      action: 'case_report_template_audiences_set',
      entityType: 'case',
      entityId: caseId,
      details: { case_id: caseId, before, after },
      ipAddress: actor.ip ?? null,
    });
    return getCaseAudienceTemplates(c, caseId);
  });
}

export async function setDefaultAudienceTemplates(pool: Pool, selection: AudienceSelection, actor: Acteur) {
  return enTransaction(pool, async (c) => {
    await c.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', [VERROU_MODELES]);
    const audiences = await getAudienceDefaults(c);
    const before: AudienceSelection = {};
    const after: AudienceSelection = {};
    for (const audience of selectedAudiences(selection)) {
      const id = selection[audience] as number | null;
      if (id !== null) await requireSelectableTemplate(c, id);
      before[audience] = audiences[audience];
      after[audience] = id;
      audiences[audience] = id;
    }
    const value = Object.fromEntries(AUDIENCES.filter((a) => audiences[a] !== null).map((a) => [a, audiences[a]]));
    await c.query(
      `INSERT INTO system_settings (key, value, updated_at, updated_by) VALUES ($1, $2::jsonb, NOW(), $3)
       ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW(), updated_by = EXCLUDED.updated_by`,
      [AUDIENCE_DEFAULTS_KEY, JSON.stringify(value), actor.userId],
    );
    await appendAuditRow(c, {
      userId: actor.userId,
      action: 'report_template_audience_default_set',
      entityType: 'report_template',
      entityId: null,
      details: { before, after },
      ipAddress: actor.ip ?? null,
    });
    return { audiences };
  });
}

export async function freezeApprovalTemplates(
  db: Queryable,
  { caseId, versionId, revisions }: { caseId: string; versionId: string; revisions: Record<ApprovalAudience, string> },
): Promise<void> {
  const audiences = Object.keys(revisions) as ApprovalAudience[];
  const { rowCount } = await db.query(
    `INSERT INTO report_approval_templates (version_id, case_id, audience, template_revision_id)
     SELECT v.id, v.case_id, m.audience, m.revision
       FROM report_versions v CROSS JOIN unnest($3::text[], $4::uuid[]) AS m(audience, revision)
      WHERE v.id = $1 AND v.case_id = $2`,
    [versionId, caseId, audiences, audiences.map((a) => revisions[a])],
  );
  if (rowCount !== audiences.length) throw new Error('approval_templates_not_frozen');
}

export async function getApprovedRevision(db: Queryable, caseId: string, versionId: string | null, audience: ApprovalAudience): Promise<string | null> {
  if (!versionId) return null;
  const { rows } = await db.query(
    'SELECT template_revision_id FROM report_approval_templates WHERE version_id = $1 AND case_id = $2 AND audience = $3',
    [versionId, caseId, audience],
  );
  return rows[0]?.template_revision_id ?? null;
}

// The full revision is checked against report_revues. Approvals without frozen rows stay valid for the full export only.
export async function hasStaleApprovalTemplates(db: Queryable, caseId: string, versionId: string | null): Promise<boolean> {
  if (!versionId) return false;
  const { rows } = await db.query(
    "SELECT audience, template_revision_id FROM report_approval_templates WHERE version_id = $1 AND case_id = $2 AND audience <> 'full'",
    [versionId, caseId],
  );
  for (const row of rows) {
    if ((await resolveAudienceTemplate(db, caseId, row.audience)).revision_id !== row.template_revision_id) return true;
  }
  return false;
}
