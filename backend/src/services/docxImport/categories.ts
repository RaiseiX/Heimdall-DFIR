export const CATEGORIES = [
  'police_inconnue', 'style_non_repris', 'tableau', 'forme', 'champ_non_repris', 'image_refusee', 'objet_incorpore',
  'en_tete_pair', 'garde_sans_titlepg', 'corps_non_importe', 'valeur_bornee', 'format_page', 'autre',
] as const;
export type Categorie = typeof CATEGORIES[number];
