import { nettoyerTexte } from './texte';
import { CATEGORIES, Categorie } from './categories';

export { CATEGORIES };
export type { Categorie };

export interface EntreeRapport { element: string; raison: string }

export const RAPPORT_MAX = 200;


export class Rapport {
  private lignes: EntreeRapport[] = [];
  private vues = new Set<string>();
  private omises = 0;
  private compte = new Map<Categorie, number>();

  ajouter(element: string, raison: string, categorie: Categorie = 'autre'): void {
    const e = nettoyerTexte(element, 80);
    const r = nettoyerTexte(raison, 200);
    const cle = `${e}\u0000${r}`;
    if (this.vues.has(cle)) return;
    this.vues.add(cle);
    this.compte.set(categorie, (this.compte.get(categorie) ?? 0) + 1);
    if (this.lignes.length >= RAPPORT_MAX - 1) {
      this.omises += 1;
      return;
    }
    this.lignes.push({ element: e, raison: r });
  }

  categories(): Record<string, number> {
    const sortie: Record<string, number> = {};
    for (const c of CATEGORIES) {
      const n = this.compte.get(c);
      if (n) sortie[c] = n;
    }
    return sortie;
  }

  vers(): EntreeRapport[] {
    if (this.omises === 0) return this.lignes.slice();
    return [...this.lignes, { element: 'rapport', raison: `${this.omises} autres elements non repris, liste tronquee` }];
  }
}
