import { refValide } from '../collab/lienSource';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ID_EVENEMENT = /^[1-9]\d{0,18}$/;
const enc = encodeURIComponent;

function fenetre(ts) {
  if (typeof ts !== 'string' || !ts) return null;
  const debut = new Date(ts);
  if (Number.isNaN(debut.getTime())) return null;
  return { debut: debut.toISOString(), fin: new Date(debut.getTime() + 1000).toISOString() };
}

export function cheminSource(caseId, ref, actuel) {
  if (typeof caseId !== 'string' || !UUID.test(caseId)) return null;
  if (!refValide(ref)) return null;
  const courant = actuel && typeof actuel === 'object' ? actuel : {};
  if (ref.t === 'preuve') return `/cases/${enc(caseId)}/evidence?piece=${enc(ref.id)}`;
  if (ref.t === 'ioc') return `/cases/${enc(caseId)}/iocs?ioc=${enc(ref.id)}`;
  const id = typeof courant.id === 'string' && ID_EVENEMENT.test(courant.id) ? courant.id : ref.id;
  const evidenceId = typeof courant.evidence_id === 'string' && UUID.test(courant.evidence_id) ? courant.evidence_id : null;
  if (!evidenceId) return `/super-timeline?caseId=${enc(caseId)}&focus=${enc(id)}`;
  const base = `/cases/${enc(caseId)}/collections/${enc(evidenceId)}/timeline?focus=${enc(id)}`;
  const f = fenetre(courant.ts);
  return f ? `${base}&startTime=${enc(f.debut)}&endTime=${enc(f.fin)}` : base;
}
