import { TONES } from '../collab/calloutTones.js';
import { TEMPLATE_KEYS } from '../sections/customSections';

export const RENDU_INTEGRE = 'heimdall-v1';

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
    if (s.editable === true && TEMPLATE_KEYS.includes(s.cle)) {
      if (vues.has(s.cle)) return;
      vues.add(s.cle);
      ordre.push({ type: 'reliee', cle: s.cle, titre: s.titre, obligatoire, starter: typeof s.starter_text === 'string' ? s.starter_text : '' });
      return;
    }
    ordre.push({ type: 'fixe', cle: s.cle, titre: s.titre, texte: typeof s.texte_fixe === 'string' ? s.texte_fixe : '', obligatoire });
  });
  return { ordre, autres: clesReliees.filter((cle) => !vues.has(cle)) };
}

export function blocksOfTemplate(contenu) {
  const blocks = objet(objet(contenu)?.structure)?.blocks;
  if (!Array.isArray(blocks)) return [];
  return blocks.filter((b) => objet(b) && typeof b.id === 'string' && b.id).map((b) => ({
    id: b.id,
    title: typeof b.title === 'string' ? b.title : '',
    tone: TONES.includes(b.tone) ? b.tone : TONES[0],
    text: typeof b.text === 'string' ? b.text : '',
  }));
}

export function titresDuPlan(plan) {
  const titres = {};
  if (!plan) return titres;
  plan.ordre.forEach((e) => { if (e.type === 'reliee') titres[e.cle] = e.titre; });
  return titres;
}
