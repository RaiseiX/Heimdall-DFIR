import { minutesAttente } from './historique/formats';

export async function remplirParIa(api, caseId) {
  const { data } = await api.aiFill(caseId, {});
  return {
    remplies: Array.isArray(data?.remplies) ? data.remplies : [],
    conflits: Array.isArray(data?.conflits) ? data.conflits : [],
    jeton: typeof data?.jeton === 'string' ? data.jeton : null,
    modele: typeof data?.modele === 'string' ? data.modele : null,
    protectedSections: Array.isArray(data?.protectedSections) ? data.protectedSections : [],
  };
}

export async function appliquerConflitsIa(api, caseId, jeton, sections) {
  const { data } = await api.aiFillAppliquer(caseId, jeton, { sections, forcer: true });
  return {
    remplies: Array.isArray(data?.remplies) ? data.remplies : [],
    ignorees: Array.isArray(data?.ignorees) ? data.ignorees : [],
    protectedSections: Array.isArray(data?.protectedSections) ? data.protectedSections : [],
  };
}

const CLES_ERREUR_RAPPORT = [
  [507, 'quota', 'casedetail.redaction.historique.erreur_quota'],
  [409, 'versions_max', 'casedetail.redaction.historique.erreur_versions_max'],
  [409, 'pdf_altere', 'casedetail.report_pdf_altere'],
  [429, 'limite_horaire', 'casedetail.redaction.historique.erreur_limite_horaire'],
  [503, 'enregistrement_differe', 'casedetail.redaction.historique.erreur_enregistrement_differe'],
];

const CODES_PARAMETRES = new Set(['limite_horaire']);

export function cleErreurRapport(err) {
  const statut = err?.response?.status;
  const code = err?.response?.data?.code;
  const trouvee = CLES_ERREUR_RAPPORT.find(([s, c]) => s === statut && c === code);
  return trouvee ? trouvee[2] : null;
}

function lireTexte(blob) {
  if (typeof blob.text === 'function') return blob.text();
  return new Promise((resolve, reject) => {
    const lecteur = new FileReader();
    lecteur.onload = () => resolve(String(lecteur.result));
    lecteur.onerror = () => reject(lecteur.error);
    lecteur.readAsText(blob);
  });
}

async function normaliserCorps(err) {
  const corps = err?.response?.data;
  if (typeof Blob === 'undefined' || !(corps instanceof Blob)) return;
  try {
    const lu = JSON.parse(await lireTexte(corps));
    err.response.data = lu && typeof lu === 'object' ? lu : {};
  } catch {
    err.response.data = {};
  }
}

export function cleAvertissementRapport(data) {
  return data && data.avertissement === 'modifications_exclues' ? 'casedetail.report_modifications_exclues' : null;
}

export function avecErreursTraduites(api, t) {
  const sortie = { ...api };
  for (const nom of ['generate', 'download', 'aiFill', 'aiFillAppliquer']) {
    if (typeof api[nom] !== 'function') continue;
    sortie[nom] = async (...args) => {
      try {
        const reponse = await api[nom](...args);
        const cleAvertissement = nom === 'generate' ? cleAvertissementRapport(reponse && reponse.data) : null;
        if (cleAvertissement) reponse.data = { ...reponse.data, avertissement_message: t(cleAvertissement) };
        return reponse;
      } catch (err) {
        await normaliserCorps(err);
        const cle = cleErreurRapport(err);
        if (cle && err.response) {
          const n = minutesAttente(err);
          const parametres = CODES_PARAMETRES.has(err.response.data?.code) ? { n, count: n } : undefined;
          err.response.data = { ...err.response.data, error: t(cle, parametres) };
        }
        throw err;
      }
    };
  }
  return sortie;
}

export function erreurAiFill(err, messageDefaut) {
  if (err?.response?.status === 410) return { cle: 'casedetail.ai_fill_expire' };
  const cle = cleErreurRapport(err);
  if (cle && !CODES_PARAMETRES.has(err?.response?.data?.code)) return { cle };
  return { message: err?.response?.data?.error || messageDefaut };
}
