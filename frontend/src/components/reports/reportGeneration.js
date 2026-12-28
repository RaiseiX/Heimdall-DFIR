import { planDuModele, titresDuPlan } from './style/planModele';
import { SECTIONS_EDITEUR } from './editor/sections';
import { PDF, WORD, isTargeted, serverFilename } from './exportTarget';

const CODES_DIFFUSION = ['passages_ia_non_valides', 'sections_obligatoires_vides', 'diffusion_sans_brouillon', 'diffusion_invalide', 'verification_delai', 'revue_non_approuvee', 'suggestions_en_attente', 'outrepasser_interdit_finale', 'audience_not_approved', 'invalid_target', 'tlp_below_report', 'target_requires_draft', 'invalid_annex_confirmation', 'annex_items_unconfirmed', 'pseudonyms_empty', 'residual_names', 'pseudonyms_unconfirmed', 'pseudonym_choice_required', 'interim_section_missing', 'interim_section_outdated', 'interim_section_exposed', 'interim_section_too_long', 'interim_number_taken', 'invalid_format', 'word_requires_draft', 'word_not_final'];

export const INTERIM = 'interim';
export const INTERIM_BLOCKED = ['missing', 'outdated', 'exposed', 'too_long'];
// These two refusals concern every final report that prints the section.
export const SECTION_REFUSED = ['exposed', 'too_long'];
// An interim report goes through every check of a final one.
export const isFinal = (diffusion) => diffusion === 'finale' || diffusion === INTERIM;

const listeDeCles = (v) => (Array.isArray(v) ? v.filter((x) => typeof x === 'string') : []);

const readPseudonymRequest = (d) => (/^[0-9a-f]{64}$/.test(d?.digest) && Number.isInteger(d.people) && Number.isInteger(d.images)
  ? { digest: d.digest, people: d.people, images: d.images } : null);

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
      ...(typeof data.filename === 'string' ? { filename: data.filename } : {}),
    };
  } catch (e) {
    const corps = e?.response?.data;
    let sections = listeDeCles(corps?.details?.sections);
    if (corps?.code === 'revue_non_approuvee' && typeof corps.details?.raison === 'string') sections = [corps.details.raison];
    if (corps?.code === 'suggestions_en_attente' && Number.isInteger(corps.details?.n)) sections = [String(corps.details.n)];
    if (corps?.code === 'interim_section_exposed' && typeof corps.details?.line === 'string') sections = [corps.details.line];
    return {
      reportId: null,
      termine: false,
      erreur: corps?.error || messageDefaut,
      aiStatus: null,
      avertissement: '',
      code: typeof corps?.code === 'string' ? corps.code : '',
      sections,
      obligatoiresVides: [],
      diffusion: null,
      ...(corps?.code === 'verification_non_confirmee' && corps.details && typeof corps.details === 'object' ? { verification: corps.details } : {}),
      ...(corps?.code === 'annex_items_unconfirmed' ? { removal: corps.details } : {}),
      ...(corps?.code === 'pseudonyms_unconfirmed' ? { pseudonyms: readPseudonymRequest(corps.details) } : {}),
    };
  }
}

export function cleErreurDiffusion(code) {
  return CODES_DIFFUSION.includes(code) ? `casedetail.report_diffusion.${code}` : null;
}

export function messageDiffusion(t, code, sections, libelle) {
  const cle = cleErreurDiffusion(code);
  if (!cle) return '';
  if (code === 'revue_non_approuvee') {
    const raison = (sections || [])[0];
    return t(['non_approuve', 'contenu_modifie', 'modele_different'].includes(raison) ? `${cle}_${raison}` : cle);
  }
  if (code === 'suggestions_en_attente') {
    const n = Number((sections || [])[0]);
    return t(cle, { n, count: n });
  }
  if (code === 'interim_section_exposed') return t(cle, { line: (sections || [])[0] || '…' });
  return t(cle, { sections: (sections || []).map(libelle).join(', ') });
}

export function optionsDiffusion(opts, { diffusion, confirmation, annexConfirmation, pseudonymConfirmation, format = PDF } = {}) {
  const choix = isFinal(diffusion) ? 'finale' : 'brouillon';
  const sortie = { ...opts, diffusion: choix, ...(format === WORD ? { format } : {}), ...(diffusion === INTERIM ? { interim: true } : {}) };
  if (choix === 'finale' && confirmation) sortie.confirmation_verification = confirmation;
  if (annexConfirmation) sortie.annex_items_confirmation = annexConfirmation;
  if (choix === 'finale' && pseudonymConfirmation) sortie.pseudonym_confirmation = pseudonymConfirmation;
  return sortie;
}

const compte = (v) => (Number.isInteger(v) && v >= 0 ? v : 0);
const objets = (v) => (Array.isArray(v) ? v.filter((x) => x && typeof x === 'object' && !Array.isArray(x)) : []);
const EMPREINTE_SERVEUR = /^[0-9a-f]{64}$/;
export const CONFIRMATION_COHERENCE_MAX = 200;

export function resumeVerification(data) {
  const d = data && typeof data === 'object' && !Array.isArray(data) ? data : {};
  const liens = d.liens && typeof d.liens === 'object' ? d.liens : {};
  const nonSources = d.non_sources && typeof d.non_sources === 'object' ? d.non_sources : {};
  const couverture = d.couverture && typeof d.couverture === 'object' ? d.couverture : {};
  return {
    empreinte: typeof d.empreinte === 'string' && EMPREINTE_SERVEUR.test(d.empreinte) ? d.empreinte : null,
    condense: typeof d.condenseCompteurs === 'string' && EMPREINTE_SERVEUR.test(d.condenseCompteurs) ? d.condenseCompteurs : null,
    liens: {
      a_reverifier: compte(liens.a_reverifier),
      introuvables: compte(liens.introuvables),
      supprimees: compte(liens.supprimees),
      items: objets(liens.items),
    },
    non_sources: { n: compte(nonSources.n), items: objets(nonSources.items) },
    couverture: { non_couverts: compte(couverture.non_couverts), ecartes: compte(couverture.ecartes), tronque: couverture.tronque === true, items: objets(couverture.items) },
    pieces_non_numerotees: compte(d.pieces_non_numerotees),
    ia_non_validee: listeDeCles(d.ia_non_validee),
    suggestions_en_attente: compte(d.suggestions_en_attente),
    commentaires_non_resolus: compte(d.commentaires_non_resolus),
  };
}

export function nombrePoints(resume) {
  return resume.liens.a_reverifier + resume.liens.introuvables + resume.liens.supprimees
    + resume.non_sources.n + resume.couverture.non_couverts + resume.pieces_non_numerotees
    + (resume.couverture.tronque ? 1 : 0) + resume.ia_non_validee.length + resume.commentaires_non_resolus;
}

export function resumeDepuisDetails(details, iaNonValidee = []) {
  if (!details || typeof details !== 'object' || Array.isArray(details)) return null;
  if (typeof details.empreinte !== 'string' || !EMPREINTE_SERVEUR.test(details.empreinte)) return null;
  if (typeof details.condenseCompteurs !== 'string' || !EMPREINTE_SERVEUR.test(details.condenseCompteurs)) return null;
  return {
    empreinte: details.empreinte,
    condense: details.condenseCompteurs,
    liens: { a_reverifier: compte(details.liens_a_reverifier), introuvables: compte(details.liens_introuvables), supprimees: compte(details.liens_supprimes), items: [] },
    non_sources: { n: compte(details.non_sources), items: [] },
    couverture: { non_couverts: compte(details.non_couverts), ecartes: compte(details.ecartes), tronque: details.couverture_tronquee === true, items: [] },
    pieces_non_numerotees: compte(details.pieces_non_numerotees),
    ia_non_validee: listeDeCles(iaNonValidee),
    suggestions_en_attente: compte(details.suggestions_en_attente),
    commentaires_non_resolus: compte(details.commentaires_non_resolus),
  };
}

export async function preparerFinale(api, caseId, target = null) {
  const echec = { fenetre: false, erreur: true, delai: false, resume: null };
  if (!api || typeof api.verificationFinale !== 'function') return echec;
  try {
    const { data } = await (isTargeted(target) ? api.verificationFinale(caseId, target) : api.verificationFinale(caseId));
    const resume = resumeVerification(data);
    const points = nombrePoints(resume);
    if (points > 0 && (!resume.empreinte || !resume.condense)) return echec;
    return { fenetre: points > 0, erreur: false, delai: false, resume, ...(data?.export ? { export: data.export } : {}) };
  } catch (e) {
    return { ...echec, delai: e?.response?.status === 503, ...(e?.response?.data?.code === 'tlp_below_report' ? { code: 'tlp_below_report' } : {}) };
  }
}

export function confirmationDe(resume, remarques = []) {
  const vues = new Set();
  (Array.isArray(remarques) ? remarques : []).forEach((r) => {
    const brut = r && typeof r.empreinte === 'string' ? r.empreinte : '';
    const hex = brut.slice(brut.indexOf(':') + 1);
    if (/^[0-9a-f]{1,32}$/.test(hex)) vues.add(hex);
  });
  return { empreinte: resume.empreinte, condense: resume.condense, coherence: [...vues].slice(0, CONFIRMATION_COHERENCE_MAX) };
}

export function cleAvertissementIa(statut) {
  if (statut === 'forbidden') return 'casedetail.report_ai_forbidden';
  if (statut === 'error') return 'casedetail.report_ai_error';
  return null;
}

export async function telechargerRapport(api, reportId, messageDefaut) {
  if (!reportId) return { blob: null, erreur: '' };
  try {
    const { data, headers } = await api.download(reportId);
    const filename = serverFilename(headers);
    return { blob: data, erreur: '', ...(filename ? { filename } : {}) };
  } catch (e) {
    return { blob: null, erreur: e?.response?.data?.error || messageDefaut };
  }
}

export async function libelleurDuModele(api, caseId, libelleDefaut, stored = {}) {
  try {
    const { data } = await api.modeleResolu(caseId);
    const titres = titresDuPlan(planDuModele(data && data.contenu, SECTIONS_EDITEUR));
    return (cle) => {
      if (stored[cle]) return stored[cle];
      return Object.prototype.hasOwnProperty.call(titres, cle) ? titres[cle] : libelleDefaut(cle);
    };
  } catch {
    return libelleDefaut;
  }
}
