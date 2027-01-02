const { parseExportTarget } = require('./reportExportTarget');
const { lireConfirmation } = require('./reportVerificationFinale');

const MAX_PRESENTATION_CARACTERES = 200;

function presentationAcceptable(corps) {
  return ['organization', 'classification', 'footer_text'].every((k) => {
    const v = corps?.[k];
    return v === undefined || v === null || (typeof v === 'string' && v.length <= MAX_PRESENTATION_CARACTERES);
  });
}

const SHA256_RE = /^[0-9a-f]{64}$/;

const refuse = (error, code) => ({ refusal: { error, ...(code ? { code } : {}) } });

function validPseudonymConfirmation(value) {
  return value === null || (typeof value === 'object' && SHA256_RE.test(String(value.digest))
    && Number.isInteger(value.images) && value.images >= 0);
}

function parseExportRequest(body) {
  const input = body ?? {};
  if (!presentationAcceptable(input)) return refuse('Paramètres de présentation invalides');
  if (input.apercu !== undefined && typeof input.apercu !== 'boolean') return refuse('Paramètres de présentation invalides');
  if (input.use_draft !== true) return refuse("Un rapport se génère à partir du brouillon de l'éditeur", 'draft_required');
  const preview = input.apercu === true;

  const requestedDiffusion = input.diffusion;
  if (requestedDiffusion !== undefined && requestedDiffusion !== 'brouillon' && requestedDiffusion !== 'finale') {
    return refuse('Diffusion attendue : brouillon ou finale', 'diffusion_invalide');
  }
  if (requestedDiffusion === 'finale' && preview) {
    return refuse('La diffusion finale exige un export versionné', 'diffusion_sans_brouillon');
  }
  if (input.outrepasser_obligatoires === true && requestedDiffusion === 'finale') {
    return refuse("L'export final ne peut pas outrepasser les sections obligatoires", 'outrepasser_interdit_finale');
  }
  const verificationConfirmation = lireConfirmation(input.confirmation_verification);
  if (verificationConfirmation === undefined) return refuse('Confirmation de vérification invalide', 'confirmation_invalide');

  const target = parseExportTarget(input.audience, input.tlp);
  if (!target) return refuse('Public ou niveau TLP invalide', 'invalid_target');
  const annexConfirmation = input.annex_items_confirmation ?? null;
  if (annexConfirmation !== null && !(typeof annexConfirmation === 'string' && SHA256_RE.test(annexConfirmation))) {
    return refuse('Confirmation des annexes invalide', 'invalid_annex_confirmation');
  }

  const pseudonymize = input.pseudonymize ?? false;
  if (typeof pseudonymize !== 'boolean') return refuse('Option de pseudonymes invalide', 'invalid_pseudonymize');
  const pseudonymConfirmation = input.pseudonym_confirmation ?? null;
  if (!validPseudonymConfirmation(pseudonymConfirmation)) return refuse('Confirmation des pseudonymes invalide', 'invalid_pseudonym_confirmation');

  const interim = input.interim ?? false;
  if (typeof interim !== 'boolean' || (interim && requestedDiffusion !== 'finale')) {
    return refuse("Un rapport d'étape exige un export final", 'invalid_interim');
  }
  const format = input.format ?? 'pdf';
  if (format !== 'pdf' && format !== 'docx') return refuse('Format attendu : pdf ou docx', 'invalid_format');
  if (format === 'docx' && preview) return refuse("L'export Word exige un export versionné", 'word_requires_draft');
  if (format === 'docx' && requestedDiffusion === 'finale') {
    return refuse('Un fichier Word est une copie de travail, jamais une version finale', 'word_not_final');
  }

  return {
    options: {
      preview,
      diffusion: preview ? null : (requestedDiffusion || 'brouillon'),
      verificationConfirmation,
      target,
      annexConfirmation,
      pseudonymize,
      pseudonymChoiceMade: (input.pseudonymize ?? null) !== null,
      pseudonymConfirmation,
      interim,
      format,
    },
  };
}

module.exports = { parseExportRequest, MAX_PRESENTATION_CARACTERES };
