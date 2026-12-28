import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import type { Pool, PoolClient } from 'pg';
import { SigningKeyError, loadSigningKey, signPayload, type SigningKey } from './reportSigning';
import { checksums, crc32Of, csvCell, zipLayout, type ZipLayout } from './reportPackageFormat';
import { verrouillerVersions } from './reportHistoryStore';
import { readTable } from './reportPseudonymStore';
import { createReplacer } from './reportPseudonyms';

const PDF_NAME = 'report.pdf';
const TRAIL_MAX_ROWS = 50_000;
const PDF_MAX_BYTES = 1024 ** 3;
const sha256 = (data: Buffer | string): string => crypto.createHash('sha256').update(data).digest('hex');

export class PackageError extends Error {
  constructor(readonly status: number, readonly code: string, message: string) {
    super(message);
  }
}

type Scope = 'whole_report' | 'this_document_only';
type FileEntry = [name: string, base64: string];
interface TrailRow { time_utc: string; actor: string | null; action: string; version: number | null; audience: string | null; row_hash: string | null }
interface PdfFacts { handle: fs.promises.FileHandle; size: number; crc: number; sha256: string }
type Audit = (client: PoolClient, action: string, details: Record<string, unknown>) => Promise<unknown>;

const REVIEW_ACTIONS: Record<string, string> = {
  en_relecture: 'review_requested', approuve: 'report_approved', brouillon: 'returned_to_draft', livre: 'report_delivered',
};
const TRAIL_ACTIONS: Record<string, string> = {
  report_version_created: 'version_created',
  report_export: 'report_exported',
  report_restore: 'version_restored',
  report_ai_draft: 'ai_draft_requested',
  report_ai_fill: 'ai_text_inserted',
  report_ai_validated: 'ai_text_validated',
  report_template_selected: 'template_changed',
  case_report_template_set: 'template_changed',
  case_report_template_audiences_set: 'template_changed',
  report_suggestion_decision: 'suggestions_decided',
  report_neutralisation_exception: 'defanging_exception_changed',
  report_verification_finale_confirmee: 'final_check_confirmed',
  report_revue_transition: '',
};

const COVERED_ACTIONS: Record<Scope, string[]> = {
  whole_report: [...new Set([...Object.values(TRAIL_ACTIONS).filter(Boolean), 'ai_text_proposed', 'working_copy_exported', ...Object.values(REVIEW_ACTIONS)])].sort(),
  this_document_only: ['report_approved', 'report_exported', 'review_requested'],
};

function trailAction(action: string, details: any): string {
  if (action === 'report_revue_transition') return REVIEW_ACTIONS[details.vers] ?? 'review_changed';
  if (action === 'report_ai_fill' && !details.sections_remplies?.length) return 'ai_text_proposed';
  if (action === 'report_export' && details.format === 'docx') return 'working_copy_exported';
  return TRAIL_ACTIONS[action];
}

async function openPdf(filePath: unknown): Promise<PdfFacts> {
  const missing = () => new PackageError(404, 'pdf_missing', 'Fichier PDF non trouvé');
  let root: string;
  let target: string;
  try {
    root = await fs.promises.realpath(path.resolve(process.env.UPLOAD_DIR || '/app/uploads'));
    target = await fs.promises.realpath(path.resolve(String(filePath || '')));
  } catch {
    throw missing();
  }
  if (!target.startsWith(root + path.sep)) throw missing();
  const handle = await fs.promises.open(target, 'r');
  try {
    const { size } = await handle.stat();
    if (size > PDF_MAX_BYTES) throw new PackageError(413, 'package_too_large', 'PDF trop volumineux');
    const hash = crypto.createHash('sha256');
    let crc = 0;
    for await (const chunk of readPdf(handle, size)) {
      hash.update(chunk);
      crc = crc32Of(chunk, crc);
    }
    return { handle, size, crc, sha256: hash.digest('hex') };
  } catch (err) {
    await handle.close().catch(() => undefined);
    throw err;
  }
}

function readPdf(handle: fs.promises.FileHandle, size: number): AsyncIterable<Buffer> {
  return size === 0 ? (async function* empty() {})() : handle.createReadStream({ start: 0, end: size - 1, autoClose: false, emitClose: false });
}

function layoutOf(pdf: PdfFacts, files: FileEntry[]): { layout: ZipLayout; contents: Buffer[] } {
  const contents = files.map(([, data]) => Buffer.from(data, 'base64'));
  const layout = zipLayout([
    { name: PDF_NAME, size: pdf.size, crc: pdf.crc },
    ...files.map(([name], i) => ({ name, size: contents[i].length, crc: crc32Of(contents[i]) })),
  ]);
  return { layout, contents };
}

async function* zipBytes(pdf: PdfFacts, files: FileEntry[]): AsyncGenerator<Buffer> {
  const { layout, contents } = layoutOf(pdf, files);
  yield layout.headers[0];
  yield* readPdf(pdf.handle, pdf.size);
  for (let i = 0; i < contents.length; i += 1) {
    yield layout.headers[i + 1];
    yield contents[i];
  }
  yield layout.trailer;
}

async function zipHash(pdf: PdfFacts, files: FileEntry[]): Promise<string> {
  const hash = crypto.createHash('sha256');
  for await (const chunk of zipBytes(pdf, files)) hash.update(chunk);
  return hash.digest('hex');
}

// The PDF comes first in the archive, so its share of the hash does not depend on the other files.
async function hashPdfPart(pdf: PdfFacts): Promise<crypto.Hash> {
  const zipPart = crypto.createHash('sha256').update(layoutOf(pdf, []).layout.headers[0]);
  const content = crypto.createHash('sha256');
  for await (const chunk of readPdf(pdf.handle, pdf.size)) {
    zipPart.update(chunk);
    content.update(chunk);
  }
  if (content.digest('hex') !== pdf.sha256) throw new PackageError(409, 'pdf_altere', 'Le PDF a changé pendant la lecture');
  return zipPart;
}

function finishZipHash(zipPart: crypto.Hash, pdf: PdfFacts, files: FileEntry[]): string {
  const { layout, contents } = layoutOf(pdf, files);
  contents.forEach((content, i) => zipPart.update(layout.headers[i + 1]).update(content));
  return zipPart.update(layout.trailer).digest('hex');
}

const REPORT_SQL = `
  SELECT r.id, r.format, r.file_path, r.pdf_sha256, r.audience, r.tlp, r.pseudonymized, r.pseudonym_digest, r.interim_number, r.created_at,
         r.template_revision_id, v.id AS version_id, v.numero, v.content_hash, v.hash_algo, v.diffusion, c.case_number,
         m.name AS template_name, tr.numero AS template_revision
    FROM reports r
    JOIN cases c ON c.id = r.case_id
    LEFT JOIN report_versions v ON v.id = r.report_version_id AND v.case_id = r.case_id
    LEFT JOIN report_template_revisions tr ON tr.id = r.template_revision_id
    LEFT JOIN report_templates m ON m.id = tr.template_id
   WHERE r.id = $1 AND r.case_id = $2`;

async function readReport(db: Pool | PoolClient, caseId: string, reportId: string): Promise<any> {
  const { rows } = await db.query(REPORT_SQL, [reportId, caseId]);
  if (rows.length === 0) throw new PackageError(404, 'report_not_found', 'Rapport non trouvé');
  return rows[0];
}

// The approval in force must cover this exact text and template, not only some earlier state of the report.
async function readApproval(client: Pool | PoolClient, caseId: string, report: any): Promise<any> {
  const { rows } = await client.query(
    `SELECT t.version_id, t.created_at, a.full_name AS approver, a.username AS approver_login,
            q.created_at AS requested_at, d.full_name AS requester, d.username AS requester_login
       FROM report_revues r
       JOIN report_revue_transitions t ON t.case_id = r.case_id AND t.version_id = r.version_approuvee_id AND t.vers = 'approuve'
       LEFT JOIN users a ON a.id = t.acteur_id
       LEFT JOIN LATERAL (
         SELECT acteur_id, created_at FROM report_revue_transitions
          WHERE case_id = r.case_id AND vers = 'en_relecture' AND created_at <= t.created_at
          ORDER BY created_at DESC LIMIT 1) q ON TRUE
       LEFT JOIN users d ON d.id = q.acteur_id
      WHERE r.case_id = $1 AND r.statut IN ('approuve', 'livre') AND r.empreinte_approuvee = $2 AND t.created_at <= $3
        AND (r.template_revision_approuvee IS NOT DISTINCT FROM $4 OR EXISTS (
          SELECT 1 FROM report_approval_templates m
           WHERE m.version_id = r.version_approuvee_id AND m.case_id = r.case_id AND m.audience = $5 AND m.template_revision_id = $4))
      ORDER BY t.created_at DESC LIMIT 1`,
    [caseId, report.content_hash, report.created_at, report.template_revision_id, report.audience ?? 'full'],
  );
  if (rows.length === 0) throw new PackageError(409, 'package_not_approved', "Le rapport n'est plus approuvé dans cet état");
  return rows[0];
}

async function findPackage(db: Pool | PoolClient, caseId: string, reportId: string): Promise<any> {
  return (await db.query('SELECT created_at, zip_sha256 FROM report_packages WHERE report_id = $1 AND case_id = $2', [reportId, caseId])).rows[0];
}

async function readTrail(client: PoolClient, caseId: string, report: any, approval: any, scope: Scope): Promise<TrailRow[]> {
  const { rows } = await client.query(
    `SELECT a.action, a.entity_id, a.details, a.created_at, a.hmac, u.full_name, u.username
       FROM audit_log a LEFT JOIN users u ON u.id = a.user_id
      WHERE a.action = ANY($2::text[]) AND a.entity_id IN (
        SELECT $1::uuid UNION SELECT id FROM report_versions WHERE case_id = $1 UNION SELECT id FROM reports WHERE case_id = $1)
      ORDER BY a.seq LIMIT ${TRAIL_MAX_ROWS + 1}`,
    [caseId, Object.keys(TRAIL_ACTIONS)],
  );
  if (rows.length > TRAIL_MAX_ROWS) throw new PackageError(413, 'package_too_large', "Trace d'audit trop longue");
  const approvalIndex = rows.findIndex((r) => r.action === 'report_revue_transition' && r.details?.vers === 'approuve' && r.details?.version_id === approval.version_id);
  const requestIndex = rows.reduce((last, r, i) => (i < approvalIndex && r.action === 'report_revue_transition' && r.details?.vers === 'en_relecture' ? i : last), -1);
  const kept = scope === 'whole_report' ? rows : rows.filter((r, i) => (
    (approvalIndex >= 0 && (i === approvalIndex || i === requestIndex)) || (r.action === 'report_export' && r.entity_id === report.id)));
  return kept.map((r) => {
    const d = r.details ?? {};
    const version = d.version_numero ?? d.numero ?? null;
    return {
      time_utc: new Date(r.created_at).toISOString(),
      actor: r.full_name || r.username || null,
      action: trailAction(r.action, d),
      version: Number.isSafeInteger(version) ? version : null,
      audience: r.action === 'report_export' ? d.audience ?? 'full' : null,
      row_hash: r.hmac ?? null,
    };
  });
}

function trailCsv(rows: TrailRow[], scope: Scope): string {
  const columns: (keyof TrailRow)[] = ['time_utc', 'actor', 'action', 'version', 'audience', 'row_hash'];
  return [
    ...(scope === 'whole_report' ? [] : ['# Partial trail: only the entries about this document.']),
    columns.join(','),
    ...rows.map((row) => columns.map((c) => csvCell(row[c])).join(',')),
  ].join('\n') + '\n';
}

const spaced = (fingerprint: string): string => (fingerprint.match(/.{4}/g) ?? []).join(' ');

function verifyText(fingerprint: string, scope: Scope): string {
  return `How to verify this package

This package holds 8 files: report.pdf, manifest.json, audit-trail.json,
audit-trail.csv, public-key.pem, VERIFY.txt, SHA256SUMS and signature.
Any other file is not signed and does not come from the platform.

1. Check the files
   sha256sum -c SHA256SUMS

2. Check the signature (OpenSSL 3)
   openssl pkeyutl -verify -pubin -inkey public-key.pem \\
     -rawin -in SHA256SUMS -sigfile signature

3. Check the key
   openssl pkey -pubin -in public-key.pem -outform DER | sha256sum
   Ask the sender for the key fingerprint by phone or in person, not in
   the message that carried this package. It must be:
   ${spaced(fingerprint)}

What this proves
   The files have not changed since the platform holding this key signed
   them. The key inside this package proves nothing until step 3 is done.

What this does not prove
   The dates come from the clock of the platform, not from an independent
   time authority. The row hashes of the audit trail can only be
   recomputed by the platform.
   The approval covers the text and the template of the report. The annexes
   are read from the case when the PDF is exported.
   The audit trail only holds the actions listed in manifest.json.
${scope === 'whole_report' ? '' : '   The audit trail is partial: it only holds the entries about this document.\n'}`;
}

// With another table, a name hidden in the PDF could come back in the manifest.
async function readUnchangedTable(db: Pool | PoolClient, caseId: string, report: any) {
  const table = await readTable(db, caseId);
  if (table.digest !== report.pseudonym_digest) throw new PackageError(409, 'pseudonyms_changed', 'La table des pseudonymes a changé depuis cet export');
  return table;
}

async function buildFiles(client: PoolClient, caseId: string, report: any, key: SigningKey): Promise<{ files: FileEntry[]; scope: Scope }> {
  const approval = await readApproval(client, caseId, report);
  const audience = report.audience ?? 'full';
  const scope: Scope = audience === 'full' && !report.pseudonymized ? 'whole_report' : 'this_document_only';
  let mask = (text: string | null): string | null => text;
  if (report.pseudonymized) {
    const table = await readUnchangedTable(client, caseId, report);
    const replacer = createReplacer(table.entries);
    mask = (text) => (text === null ? null : replacer.replace(text));
  }
  const trail = (await readTrail(client, caseId, report, approval, scope)).map((row) => ({ ...row, actor: mask(row.actor) }));
  const manifest = {
    format: 'heimdall-report-package/1',
    case_number: mask(report.case_number),
    report_version: report.numero,
    audience,
    tlp: report.tlp ? `TLP:${String(report.tlp).toUpperCase().replace('_', '+')}` : null,
    distribution: report.interim_number ? 'interim' : 'final',
    interim_number: report.interim_number ?? null,
    names_replaced: Boolean(report.pseudonymized),
    template: report.template_name ? { name: mask(report.template_name), revision: report.template_revision } : null,
    requested_by: mask(approval.requester || approval.requester_login || null),
    approved_by: mask(approval.approver || approval.approver_login || null),
    approved_at: new Date(approval.created_at).toISOString(),
    exported_at: new Date(report.created_at).toISOString(),
    content_hash: `${report.hash_algo}:${report.content_hash}`,
    pdf_sha256: report.pdf_sha256,
    // The annexes are read from the case at export time, after the approval.
    approval_covers: ['text', 'template'],
    audit_trail: { scope, entries: trail.length, actions: COVERED_ACTIONS[scope] },
    signing_key: key.fingerprint,
  };
  const texts: [string, string][] = [
    ['manifest.json', `${JSON.stringify(manifest, null, 2)}\n`],
    ['audit-trail.json', `${JSON.stringify({ scope, entries: trail }, null, 2)}\n`],
    ['audit-trail.csv', trailCsv(trail, scope)],
    ['public-key.pem', key.publicKeyPem],
    ['VERIFY.txt', verifyText(key.fingerprint, scope)],
  ];
  const sums = checksums([{ name: PDF_NAME, sha256: report.pdf_sha256 }, ...texts.map(([name, text]) => ({ name, sha256: sha256(text) }))]);
  return {
    scope,
    files: [
      ...texts.map(([name, text]): FileEntry => [name, Buffer.from(text).toString('base64')]),
      ['SHA256SUMS', Buffer.from(sums).toString('base64')],
      ['signature', signPayload(key, Buffer.from(sums)).toString('base64')],
    ],
  };
}

export async function createPackage(pool: Pool, caseId: string, reportId: string, { userId, audit }: { userId: string; audit: Audit }) {
  let key: SigningKey;
  try {
    key = loadSigningKey();
  } catch (err) {
    if (err instanceof SigningKeyError) throw new PackageError(503, 'signing_unavailable', "La clé de signature n'est pas configurée");
    throw err;
  }
  const report = await readReport(pool, caseId, reportId);
  if (report.format !== 'pdf' || !report.version_id || report.diffusion !== 'finale' || !report.pdf_sha256) {
    throw new PackageError(409, 'package_not_final', "Seul un rapport final ou d'étape a un paquet signé");
  }
  // Checked again under the lock; here it avoids reading a large PDF for nothing.
  const ready = await findPackage(pool, caseId, reportId);
  if (ready) return { report_id: reportId, ...ready, created: false };
  await readApproval(pool, caseId, report);
  if (report.pseudonymized) await readUnchangedTable(pool, caseId, report);
  const pdf = await openPdf(report.file_path);
  try {
    if (pdf.sha256 !== report.pdf_sha256) throw new PackageError(409, 'pdf_altere', 'Le PDF ne correspond plus à son empreinte');
    const pdfPart = await hashPdfPart(pdf);
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      // Same lock as the review transitions: the approval cannot be withdrawn while the package is signed.
      await verrouillerVersions(client, caseId);
      const existing = await findPackage(client, caseId, reportId);
      if (existing) {
        await client.query('ROLLBACK');
        return { report_id: reportId, ...existing, created: false };
      }
      const { files, scope } = await buildFiles(client, caseId, report, key);
      const zipSha256 = finishZipHash(pdfPart, pdf, files);
      await client.query('INSERT INTO report_signing_keys (fingerprint, public_key_pem) VALUES ($1, $2) ON CONFLICT DO NOTHING', [key.fingerprint, key.publicKeyPem]);
      const { rows } = await client.query(
        `INSERT INTO report_packages (report_id, case_id, files, zip_sha256, key_fingerprint, created_by)
         VALUES ($1, $2, $3::jsonb, $4, $5, $6) RETURNING created_at, zip_sha256`,
        [reportId, caseId, JSON.stringify(files), zipSha256, key.fingerprint, userId],
      );
      await audit(client, 'report_package_created', {
        case_id: caseId, version_id: report.version_id, pdf_sha256: report.pdf_sha256, zip_sha256: zipSha256, key_fingerprint: key.fingerprint, audit_trail: scope,
      });
      await client.query('COMMIT');
      return { report_id: reportId, ...rows[0], created: true };
    } catch (err) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw err;
    } finally {
      client.release();
    }
  } finally {
    await pdf.handle.close().catch(() => undefined);
  }
}

export async function openPackage(pool: Pool, caseId: string, reportId: string) {
  const report = await readReport(pool, caseId, reportId);
  const { rows } = await pool.query('SELECT files, zip_sha256 FROM report_packages WHERE report_id = $1 AND case_id = $2', [reportId, caseId]);
  if (rows.length === 0) throw new PackageError(404, 'package_not_found', 'Paquet non trouvé');
  const files: FileEntry[] = rows[0].files;
  const manifest = JSON.parse(Buffer.from(files.find(([name]) => name === 'manifest.json')?.[1] ?? '', 'base64').toString('utf8') || '{}');
  const pdf = await openPdf(report.file_path);
  const close = () => pdf.handle.close().catch(() => undefined);
  try {
    if (await zipHash(pdf, files) !== rows[0].zip_sha256) throw new PackageError(409, 'package_altered', 'Le paquet ne correspond plus à son empreinte');
    const safeCase = String(manifest.case_number ?? 'case').replace(/[^A-Za-z0-9._+-]+/g, '-').slice(0, 80);
    const step = report.interim_number ? `_interim-${report.interim_number}` : '';
    return {
      filename: `${safeCase}_${report.audience ?? 'full'}_v${report.numero}${step}_report-package.zip`,
      size: layoutOf(pdf, files).layout.totalSize,
      zipSha256: String(rows[0].zip_sha256),
      versionId: String(report.version_id),
      bytes: () => zipBytes(pdf, files),
      close,
    };
  } catch (err) {
    await close();
    throw err;
  }
}

export async function listPackages(pool: Pool, caseId: string) {
  const { rows } = await pool.query('SELECT report_id, created_at, zip_sha256 FROM report_packages WHERE case_id = $1', [caseId]);
  return rows;
}

export async function signingStatus(pool: Pool) {
  const { rows } = await pool.query('SELECT fingerprint, public_key_pem, first_used_at FROM report_signing_keys ORDER BY first_used_at DESC');
  try {
    const key = loadSigningKey();
    const used = rows.find((r) => r.fingerprint === key.fingerprint);
    return {
      status: 'ready',
      current: { fingerprint: key.fingerprint, public_key_pem: key.publicKeyPem, first_used_at: used?.first_used_at ?? null },
      previous: rows.filter((r) => r.fingerprint !== key.fingerprint),
    };
  } catch (err) {
    if (!(err instanceof SigningKeyError)) throw err;
    return { status: err.code === 'SIGNING_KEY_MISSING' ? 'missing' : 'invalid', current: null, previous: rows };
  }
}
