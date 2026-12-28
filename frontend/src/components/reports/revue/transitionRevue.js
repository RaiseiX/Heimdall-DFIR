import { reportsAPI } from '../../../utils/api';

export const MOTIF_MAX = 300;

const CODES = new Set([
  'relecteur_requis', 'relecteur_est_demandeur', 'relecteur_sans_acces', 'relecteur_non_independant', 'motif_invalide',
  'acteur_non_autorise', 'revue_concurrente', 'suggestions_en_attente', 'commentaires_a_confirmer', 'sections_obligatoires_vides', 'section_titles_conflict',
  'modifications_non_enregistrees', 'transition_interdite', 'livraison_sans_export_final', 'delivery_requires_package', 'limite',
]);

const listeDeCles = (v) => (Array.isArray(v) ? v.filter((x) => typeof x === 'string') : []);

export function erreurTransition(e) {
  const reponse = e && e.response ? e.response : null;
  const corps = reponse && reponse.data && typeof reponse.data === 'object' ? reponse.data : {};
  let code = typeof corps.code === 'string' && CODES.has(corps.code) ? corps.code : 'erreur';
  if (code === 'erreur' && reponse && reponse.status === 429) code = 'limite';
  const details = corps.details && typeof corps.details === 'object' ? corps.details : {};
  const audiences = Array.isArray(details.audiences)
    ? details.audiences.filter((a) => a && typeof a.audience === 'string').map((a) => ({ audience: a.audience, sections: listeDeCles(a.sections) }))
    : [];
  const conflicts = (Array.isArray(details.conflicts) ? details.conflicts : [])
    .filter((c) => c && [c.audience, c.section, c.main_title, c.audience_title].every((v) => typeof v === 'string'));
  return { ok: false, code, sections: listeDeCles(details.sections), ...(audiences.length ? { audiences } : {}), ...(conflicts.length ? { conflicts } : {}) };
}

export async function transitionner(caseId, corps) {
  try {
    await reportsAPI.transitionRevue(caseId, corps);
    return { ok: true };
  } catch (e) {
    return erreurTransition(e);
  }
}

export function corpsTransition(revue, vers, extra = {}) {
  const corps = { vers, revision: revue && Number.isSafeInteger(revue.revision) ? revue.revision : 0 };
  if (extra.relecteurId) corps.relecteur_id = extra.relecteurId;
  if (typeof extra.motif === 'string' && extra.motif.trim() !== '') corps.motif = extra.motif.trim();
  if (extra.confirmerCommentaires === true) corps.confirmer_commentaires = true;
  return corps;
}

export function empreinteCourte(hash) {
  if (typeof hash !== 'string' || hash.length < 12) return '';
  return `${hash.slice(0, 4)}…${hash.slice(-4)}`;
}

export function dateUtc(iso) {
  if (typeof iso !== 'string' || iso.length < 16) return '';
  return `${iso.slice(0, 10)} ${iso.slice(11, 16)} UTC`;
}

export function empreinteDeRevue(approbation) {
  if (!approbation) return null;
  const h = approbation.content_hash || approbation.empreinte;
  return typeof h === 'string' && h.length > 0 ? h : null;
}
