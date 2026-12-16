export function avisRestauration(t, { par, numero_source: numero }) {
  const base = 'casedetail.redaction.historique';
  const nom = par && typeof par.nom === 'string' ? par.nom.trim() : '';
  if (nom) return t(`${base}.restauration_par`, { nom, numero });
  return t(`${base}.restauration_par_inconnu`, { numero });
}
