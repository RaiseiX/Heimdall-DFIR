type Base = { query: (sql: string, params?: unknown[]) => Promise<{ rows: any[] }> };

const PASSES_MAX = 5;

const uniques = (ids: string[]): string[] => [...new Set(ids.map((i) => String(i).toLowerCase()))];

export async function lireNumeros(db: Base, caseId: string, evidenceIds: string[]): Promise<Map<string, number>> {
  const sortie = new Map<string, number>();
  const ids = uniques(evidenceIds);
  if (ids.length === 0) return sortie;
  const { rows } = await db.query(
    'SELECT evidence_id::text AS evidence_id, numero FROM report_pieces WHERE case_id = $1 AND evidence_id = ANY($2::uuid[])',
    [caseId, ids],
  );
  for (const r of rows) sortie.set(String(r.evidence_id), Number(r.numero));
  return sortie;
}

export async function attribuerNumeros(db: Base, caseId: string, evidenceIds: string[]): Promise<Map<string, number>> {
  const ids = uniques(evidenceIds);
  if (ids.length === 0) return new Map();
  let existants = await lireNumeros(db, caseId, ids);
  for (let passe = 0; passe < PASSES_MAX && ids.some((i) => !existants.has(i)); passe += 1) {
    const { rows } = await db.query('SELECT COALESCE(max(numero), 0)::int AS m FROM report_pieces WHERE case_id = $1', [caseId]);
    let suivant = Number(rows[0]?.m ?? 0) + 1;
    for (const id of ids) {
      if (existants.has(id)) continue;
      const r = await db.query(
        'INSERT INTO report_pieces (case_id, evidence_id, numero) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING RETURNING numero',
        [caseId, id, suivant],
      );
      if (r.rows.length > 0) suivant += 1;
    }
    existants = await lireNumeros(db, caseId, ids);
  }
  const sortie = new Map<string, number>();
  for (const id of ids) {
    const n = existants.get(id);
    if (n !== undefined) sortie.set(id, n);
  }
  return sortie;
}
