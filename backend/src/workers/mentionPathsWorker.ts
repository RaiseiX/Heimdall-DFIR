import { Worker, Job } from 'bullmq';
import { Pool } from 'pg';
import { createRedisConnection, MentionIndexJobData } from '../config/queue';
import { CHEMINS_MAX, NOM_FILE, calculerSignature } from '../services/reportMentionsChemins';
import { UUID_MIN_RE } from '../services/reportMentionsModele';

export type MentionPathsDeps = { db: any; plafond?: number };

export type MentionPathsResultat = { nb_chemins: number; tronque: boolean };

async function marquerErreur(db: any, caseId: string, signature: string): Promise<void> {
  try {
    await db.query(
      `INSERT INTO case_mention_index_state (case_id, signature, statut) VALUES ($1, $2, 'erreur')
       ON CONFLICT (case_id) DO UPDATE SET statut = 'erreur', signature = EXCLUDED.signature, updated_at = NOW()`,
      [caseId, signature],
    );
  } catch {
    return;
  }
}

export async function processMentionPaths(data: MentionIndexJobData, deps: MentionPathsDeps): Promise<MentionPathsResultat> {
  const caseId = data && typeof data.caseId === 'string' ? data.caseId : '';
  if (!UUID_MIN_RE.test(caseId)) throw new Error('caseId invalide');
  const plafond = deps.plafond ?? CHEMINS_MAX;
  const client = await deps.db.connect();
  let signature = '';
  try {
    await client.query('BEGIN');
    await client.query("SELECT pg_advisory_xact_lock(hashtextextended('mention_paths:' || $1, 0))", [caseId]);
    await client.query("SET LOCAL statement_timeout = '10min'");
    signature = await calculerSignature(client, caseId);
    await client.query(
      `INSERT INTO case_mention_index_state (case_id, signature, statut) VALUES ($1, $2, 'construction')
       ON CONFLICT (case_id) DO UPDATE SET statut = 'construction', signature = EXCLUDED.signature, updated_at = NOW()`,
      [caseId, signature],
    );
    await client.query('DELETE FROM case_mention_paths WHERE case_id = $1', [caseId]);
    const insere = await client.query(
      `INSERT INTO case_mention_paths (case_id, path, evidence_id)
       SELECT $1, path, (array_agg(evidence_id))[1]
         FROM collection_timeline
        WHERE case_id = $1 AND path <> '' AND octet_length(path) <= 2000
        GROUP BY path
        LIMIT $2`,
      [caseId, plafond],
    );
    const nb = Number(insere.rowCount ?? 0);
    const tronque = nb >= plafond;
    await client.query(
      `UPDATE case_mention_index_state
          SET statut = 'pret', nb_chemins = $2, tronque = $3, construit_le = NOW(), signature = $4, updated_at = NOW()
        WHERE case_id = $1`,
      [caseId, nb, tronque, signature],
    );
    await client.query('COMMIT');
    return { nb_chemins: nb, tronque };
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    await marquerErreur(deps.db, caseId, signature);
    throw err;
  } finally {
    client.release();
  }
}

if (process.env.NODE_ENV !== 'test') {
  const pool = new Pool({ host: process.env.DB_HOST || 'db', database: process.env.DB_NAME || 'forensiclab', user: process.env.DB_USER || 'forensiclab', password: process.env.DB_PASSWORD });
  new Worker<MentionIndexJobData>(NOM_FILE, async (job: Job<MentionIndexJobData>) => {
    await processMentionPaths(job.data, { db: pool });
  }, { connection: createRedisConnection(), concurrency: 1 });
}
