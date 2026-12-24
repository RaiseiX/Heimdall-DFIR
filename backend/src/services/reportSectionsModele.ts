import { TEMPLATE_KEYS } from './reportCustomSections';
import { CLES_SECTIONS } from './reportDraftMigration';

export interface SectionModele {
  cle: string;
  titre: string;
  texte_fixe?: string;
  editable?: true;
  starter_text?: string;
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
    const editable = s.editable === true && TEMPLATE_KEYS.includes(s.cle);
    const reliee = editable || (CLES_SECTIONS as readonly string[]).includes(s.cle);
    const section: SectionModele = { cle: s.cle, titre: s.titre, obligatoire: s.obligatoire === true, reliee };
    if (!reliee && typeof s.texte_fixe === 'string' && s.texte_fixe) section.texte_fixe = s.texte_fixe;
    if (editable) {
      section.editable = true;
      if (typeof s.starter_text === 'string' && s.starter_text) section.starter_text = s.starter_text;
    }
    resultat.push(section);
  }
  return resultat;
}

export interface SectionTitleConflict { section: string; main_title: string; audience_title: string }

// Every template numbers its editable sections from template_01, so the same key can mean two different sections.
export function sectionTitleConflicts(main: unknown, audienceTemplate: unknown, written: Record<string, string> = {}): SectionTitleConflict[] {
  const mainTitles = new Map(sectionsDuModele(main).filter((s) => s.editable).map((s) => [s.cle, s.titre]));
  return sectionsDuModele(audienceTemplate).filter((s) => s.editable).flatMap((s) => {
    const own = s.titre.trim();
    // The written title is the one printed, so it counts even when both templates agree.
    const other = [written[s.cle], mainTitles.get(s.cle)].map((t) => (t ?? '').trim()).find((t) => t !== '' && t !== own);
    return other === undefined ? [] : [{ section: s.cle, main_title: other, audience_title: own }];
  });
}
