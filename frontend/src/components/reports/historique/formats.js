export const NATURES_JOURNAL = [
  'ecriture', 'suppression', 'collage', 'mise_en_forme', 'validation_ia',
  'marque_ia', 'mixte', 'remplissage_ia', 'restauration',
];

export const NATURES_AVEC_SECTIONS = new Set(['ecriture', 'mixte', 'mise_en_forme']);

export const JOUR_MS = 24 * 60 * 60 * 1000;

const valide = (valeur) => {
  const d = new Date(valeur);
  return Number.isNaN(d.getTime()) ? null : d;
};

const memeJour = (a, b) => a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate();

export function formaterHeure(valeur, langue) {
  const d = valide(valeur);
  if (!d) return '';
  return new Intl.DateTimeFormat(langue, { hour: '2-digit', minute: '2-digit' }).format(d);
}

export function formaterMoment(valeur, langue, maintenant = new Date()) {
  const d = valide(valeur);
  if (!d) return '';
  const heure = formaterHeure(d, langue);
  if (memeJour(d, maintenant)) return heure;
  const jour = new Intl.DateTimeFormat(langue, { day: 'numeric', month: 'short' }).format(d);
  return `${jour} ${heure}`;
}

export function formaterPlage(debut, fin, langue, maintenant = new Date()) {
  const a = formaterMoment(debut, langue, maintenant);
  const b = formaterHeure(fin, langue);
  const d = valide(debut);
  const f = valide(fin);
  if (!d || !f || !b) return a;
  if (formaterHeure(d, langue) === b && memeJour(d, f)) return a;
  if (memeJour(d, f)) return `${a}–${b}`;
  return `${a} – ${formaterMoment(fin, langue, maintenant)}`;
}

export function statutErreur(err) {
  const s = err && err.response ? err.response.status : null;
  return typeof s === 'number' ? s : null;
}

export function codeMetier(err) {
  const c = err && err.response && err.response.data ? err.response.data.code : null;
  return typeof c === 'string' ? c : null;
}

export function minutesAttente(err) {
  const reponse = err && err.response ? err.response : null;
  const entetes = reponse && reponse.headers ? reponse.headers : null;
  const brut = (entetes && (entetes['retry-after'] ?? entetes['Retry-After'])) ?? (reponse && reponse.data ? reponse.data.retry_after : null);
  const secondes = Number(brut);
  if (!Number.isFinite(secondes) || secondes <= 0) return 1;
  return Math.max(1, Math.ceil(secondes / 60));
}

export function cleErreurServeur(err) {
  const statut = statutErreur(err);
  const code = codeMetier(err);
  if (statut === 507 && code === 'quota') return 'erreur_quota';
  if (statut === 409 && code === 'versions_max') return 'erreur_versions_max';
  if (statut === 503 && code === 'delai') return 'erreur_delai';
  if (statut === 429 && code === 'occupe') return 'erreur_occupe';
  if (statut === 429 && code === 'limite_horaire') return 'erreur_limite_horaire';
  if (statut === 503 && code === 'enregistrement_differe') return 'erreur_enregistrement_differe';
  return null;
}

export function messageErreur(t, err, cle) {
  const dediee = cleErreurServeur(err);
  if (dediee) {
    const n = minutesAttente(err);
    return t(`casedetail.redaction.historique.${dediee}`, { n, count: n });
  }
  const base = t(`casedetail.redaction.historique.${cle}`);
  if (statutErreur(err) === null) return `${base} ${t('casedetail.redaction.historique.erreur_reseau')}`;
  return base;
}
