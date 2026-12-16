export async function lancerGeneration(api, caseId, opts, messageDefaut) {
  try {
    const { data } = await api.generate(caseId, opts);
    return { reportId: data.report?.id ?? null, termine: true, erreur: '', aiStatus: data.ai_narrative_status ?? null, avertissement: data.avertissement_message || '' };
  } catch (e) {
    return { reportId: null, termine: false, erreur: e?.response?.data?.error || messageDefaut, aiStatus: null, avertissement: '' };
  }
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
