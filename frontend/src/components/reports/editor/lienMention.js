import { TYPES_MENTION } from '../collab/mentionRapport';

const DOSSIER = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const enc = encodeURIComponent;

export function lienMention(caseId, mention) {
  if (typeof caseId !== 'string' || !DOSSIER.test(caseId)) return null;
  if (!mention || !TYPES_MENTION.includes(mention.type)) return null;
  const { type, libelle } = mention;
  if (type === 'preuve') return `/cases/${enc(caseId)}/evidence`;
  if (typeof libelle !== 'string' || !libelle) return null;
  const base = `/super-timeline?caseId=${enc(caseId)}`;
  if (type === 'hote') return `${base}&hostFilter=${enc(libelle)}&hostFilterOp=equals`;
  if (type === 'compte') return `${base}&userFilter=${enc(libelle)}&userFilterOp=equals`;
  return `${base}&search=${enc(libelle)}`;
}

export default lienMention;
