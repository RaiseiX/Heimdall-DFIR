import { ErreurMentions } from './reportMentionsRecherche';
import type { Ref } from './reportLiensModele';
import {
  cleRef, evenementsParId, evenementsParEmpreinte, preuvesParId, iocsParId,
} from './reportLiensVersion';
import type { Courant } from './reportLiensVersion';

export const DELAI_RESOLUTION = '5s';
export const LIENS_RESOLUTION_MAX = 200;

export type StatutLien = 'a_jour' | 'a_reverifier' | 'deplacee' | 'supprimee' | 'introuvable';

export type ResolutionLien = {
  t: Ref['t'];
  id: string;
  v: string;
  statut: StatutLien;
  changements?: string[];
  actuel?: { v: string; libelle: string; ts?: string; sha256?: string; evidence_id?: string; id?: string };
};

type Base = { query: (sql: string, params?: unknown[]) => Promise<{ rows: any[] }> };

function dedoublonner(refs: Ref[]): Ref[] {
  const vues = new Set<string>();
  const sortie: Ref[] = [];
  for (const r of refs) {
    const k = `${cleRef(r)}:${r.v}`;
    if (vues.has(k)) continue;
    vues.add(k);
    sortie.push(r);
  }
  return sortie;
}

const idsDe = (refs: Ref[], t: Ref['t']): string[] => [...new Set(refs.filter((r) => r.t === t).map((r) => r.id))];

export async function appartenanceDossier(db: Base, caseId: string, refs: Ref[]): Promise<boolean> {
  const uniques = dedoublonner(refs);
  if (uniques.length === 0) return true;
  const evenements = await evenementsParId(db, caseId, idsDe(uniques, 'evenement'));
  const preuves = await preuvesParId(db, caseId, idsDe(uniques, 'preuve'));
  const iocs = await iocsParId(db, caseId, idsDe(uniques, 'ioc'));
  for (const r of uniques) {
    const source = r.t === 'evenement' ? evenements : r.t === 'preuve' ? preuves : iocs;
    const courant = source.get(r.id);
    if (!courant || courant.v !== r.v) return false;
    if (r.t === 'evenement' && r.d !== undefined && courant.d !== r.d) return false;
    if (r.t === 'preuve' && r.h !== undefined && courant.sha256 !== r.h) return false;
  }
  return true;
}

async function suppressionsPreuves(db: Base, caseId: string, ids: string[]): Promise<Set<string>> {
  if (ids.length === 0) return new Set();
  const { rows } = await db.query(
    `SELECT DISTINCT lower(target_id) AS id FROM case_deletion_operations
      WHERE case_id = $1 AND operation_type = 'delete_evidence' AND status = 'completed' AND lower(target_id) = ANY($2::text[])`,
    [caseId, ids],
  );
  return new Set(rows.map((r) => String(r.id)));
}

async function suppressionsIocs(db: Base, caseId: string, ids: string[]): Promise<Set<string>> {
  if (ids.length === 0) return new Set();
  const { rows } = await db.query(
    `SELECT DISTINCT entity_id::text AS id FROM audit_log
      WHERE action = 'delete_ioc' AND entity_type = 'ioc' AND entity_id = ANY($2::uuid[]) AND details->>'case_id' = $1`,
    [caseId, ids],
  );
  return new Set(rows.map((r) => String(r.id)));
}

function actuelDe(c: Courant, avecId = false): NonNullable<ResolutionLien['actuel']> {
  const actuel: NonNullable<ResolutionLien['actuel']> = { v: c.v, libelle: c.libelle };
  if (c.ts !== undefined) actuel.ts = c.ts;
  if (c.sha256 !== undefined) actuel.sha256 = c.sha256;
  if (c.evidence_id !== undefined) actuel.evidence_id = c.evidence_id;
  if (avecId) actuel.id = c.id;
  return actuel;
}

export async function resoudreLiens(
  db: Base,
  caseId: string,
  refs: Ref[],
  maintenant: Date = new Date(),
): Promise<{ verifie_le: string; resolutions: ResolutionLien[] }> {
  if (refs.length > LIENS_RESOLUTION_MAX) throw new ErreurMentions(400, 'refs');
  const uniques = dedoublonner(refs);
  const verifie_le = maintenant.toISOString();
  if (uniques.length === 0) return { verifie_le, resolutions: [] };

  const idsEvt = idsDe(uniques, 'evenement');
  const idsPrv = idsDe(uniques, 'preuve');
  const idsIoc = idsDe(uniques, 'ioc');

  const evenements = await evenementsParId(db, caseId, idsEvt);
  const preuves = await preuvesParId(db, caseId, idsPrv);
  const iocs = await iocsParId(db, caseId, idsIoc);

  const empreintes = [...new Set(uniques.filter((r) => r.t === 'evenement' && r.d !== undefined && !evenements.has(r.id)).map((r) => r.d as string))];
  const deplaces = await evenementsParEmpreinte(db, caseId, empreintes);

  const prvManquantes = idsPrv.filter((id) => !preuves.has(id));
  const iocManquants = idsIoc.filter((id) => !iocs.has(id));
  const prvSupprimees = await suppressionsPreuves(db, caseId, prvManquantes);
  const iocSupprimes = await suppressionsIocs(db, caseId, iocManquants);

  const resolutions = uniques.map((r): ResolutionLien => {
    const base = { t: r.t, id: r.id, v: r.v };
    if (r.t === 'evenement') {
      const c = evenements.get(r.id);
      if (c) return { ...base, statut: c.v === r.v ? 'a_jour' : 'a_reverifier', actuel: actuelDe(c) };
      const d = r.d !== undefined ? deplaces.get(r.d) : undefined;
      if (d) return { ...base, statut: 'deplacee', actuel: actuelDe(d, true) };
      return { ...base, statut: 'introuvable' };
    }
    if (r.t === 'preuve') {
      const c = preuves.get(r.id);
      if (c) {
        const changements: string[] = [];
        if (r.h !== undefined && c.sha256 !== undefined && c.sha256 !== r.h) changements.push('empreinte');
        const statut: StatutLien = c.v === r.v && changements.length === 0 ? 'a_jour' : 'a_reverifier';
        return { ...base, statut, ...(changements.length > 0 ? { changements } : {}), actuel: actuelDe(c) };
      }
      if (prvSupprimees.has(r.id)) return { ...base, statut: 'supprimee' };
      return { ...base, statut: 'introuvable' };
    }
    const c = iocs.get(r.id);
    if (c) return { ...base, statut: c.v === r.v ? 'a_jour' : 'a_reverifier', actuel: actuelDe(c) };
    if (iocSupprimes.has(r.id)) return { ...base, statut: 'supprimee' };
    return { ...base, statut: 'introuvable' };
  });
  return { verifie_le, resolutions };
}
