const RENDU_INTEGRE = 'heimdall-v1';

const objet = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : null);

export function planDuModele(contenu, clesReliees) {
  const c = objet(contenu);
  if (!c || c.rendu === RENDU_INTEGRE) return null;
  const liste = objet(c.structure)?.sections;
  if (!Array.isArray(liste)) return null;
  const ordre = [];
  const vues = new Set();
  liste.forEach((e) => {
    const s = objet(e);
    if (!s || typeof s.cle !== 'string' || !s.cle || typeof s.titre !== 'string') return;
    const obligatoire = s.obligatoire === true;
    if (clesReliees.includes(s.cle)) {
      if (vues.has(s.cle)) return;
      vues.add(s.cle);
      ordre.push({ type: 'reliee', cle: s.cle, titre: s.titre, obligatoire });
      return;
    }
    ordre.push({ type: 'fixe', cle: s.cle, titre: s.titre, texte: typeof s.texte_fixe === 'string' ? s.texte_fixe : '', obligatoire });
  });
  return { ordre, autres: clesReliees.filter((cle) => !vues.has(cle)) };
}

export function titresDuPlan(plan) {
  const titres = {};
  if (!plan) return titres;
  plan.ordre.forEach((e) => { if (e.type === 'reliee') titres[e.cle] = e.titre; });
  return titres;
}
