import { CLES_SECTIONS } from './reportDraftMigration';

export interface SectionModele {
  cle: string;
  titre: string;
  texte_fixe?: string;
  obligatoire: boolean;
  reliee: boolean;
}

const objet = (v: unknown): Record<string, any> | null =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, any>) : null;

export function sectionsDuModele(contenu: unknown): SectionModele[] {
  const liste = objet(objet(contenu)?.structure)?.sections;
  if (!Array.isArray(liste)) return [];
  const resultat: SectionModele[] = [];
  for (const e of liste) {
    const s = objet(e);
    if (!s || typeof s.cle !== 'string' || !s.cle || typeof s.titre !== 'string') continue;
    const reliee = (CLES_SECTIONS as readonly string[]).includes(s.cle);
    const section: SectionModele = { cle: s.cle, titre: s.titre, obligatoire: s.obligatoire === true, reliee };
    if (!reliee && typeof s.texte_fixe === 'string' && s.texte_fixe) section.texte_fixe = s.texte_fixe;
    resultat.push(section);
  }
  return resultat;
}
