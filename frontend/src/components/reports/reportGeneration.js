import { planDuModele, titresDuPlan } from './style/planModele';
import { SECTIONS_EDITEUR } from './editor/sections';

const CODES_DIFFUSION = ['passages_ia_non_valides', 'sections_obligatoires_vides', 'diffusion_sans_brouillon', 'diffusion_invalide', 'outrepasser_reserve_admin'];

const listeDeCles = (v) => (Array.isArray(v) ? v.filter((x) => typeof x === 'string') : []);

export async function lancerGeneration(api, caseId, opts, messageDefaut) {
  try {
    const { data } = await api.generate(caseId, opts);
    return {
      reportId: data.report?.id ?? null,
      termine: true,
      erreur: '',
      aiStatus: data.ai_narrative_status ?? null,
      avertissement: data.avertissement_message || '',
      code: '',
      sections: [],
      obligatoiresVides: listeDeCles(data.sections_obligatoires_vides),
      diffusion: typeof data.version?.diffusion === 'string' ? data.version.diffusion : null,
    };
  } catch (e) {
    const corps = e?.response?.data;
    return {
      reportId: null,
      termine: false,
      erreur: corps?.error || messageDefaut,
      aiStatus: null,
      avertissement: '',
      code: typeof corps?.code === 'string' ? corps.code : '',
      sections: listeDeCles(corps?.details?.sections),
      obligatoiresVides: [],
      diffusion: null,
    };
  }
}

export function cleErreurDiffusion(code) {
  return CODES_DIFFUSION.includes(code) ? `casedetail.report_diffusion.${code}` : null;
}

export function messageDiffusion(t, code, sections, libelle) {
  const cle = cleErreurDiffusion(code);
  if (!cle) return '';
  return t(cle, { sections: (sections || []).map(libelle).join(', ') });
}

export function optionsDiffusion(opts, { diffusion, outrepasser } = {}) {
  const choix = diffusion === 'finale' ? 'finale' : 'brouillon';
  const sortie = { ...opts, diffusion: choix };
  if (choix === 'finale' && outrepasser === true) sortie.outrepasser_obligatoires = true;
  return sortie;
}

export function cleAvertissementIa(statut) {
  if (statut === 'forbidden') return 'casedetail.report_ai_forbidden';
  if (statut === 'error') return 'casedetail.report_ai_error';
  return null;
}

export async function telechargerRapport(api, reportId, messageDefaut) {
  if (!reportId) return { blob: null, erreur: '' };
  try {
    const { data } = await api.download(reportId);
    return { blob: data, erreur: '' };
  } catch (e) {
    return { blob: null, erreur: e?.response?.data?.error || messageDefaut };
  }
}

export async function libelleurDuModele(api, caseId, libelleDefaut) {
  try {
    const { data } = await api.modeleResolu(caseId);
    const titres = titresDuPlan(planDuModele(data && data.contenu, SECTIONS_EDITEUR));
    return (cle) => (Object.prototype.hasOwnProperty.call(titres, cle) ? titres[cle] : libelleDefaut(cle));
  } catch {
    return libelleDefaut;
  }
}
