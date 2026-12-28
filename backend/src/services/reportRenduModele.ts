import { estBlocSansTexte } from './reportRichText';
import { RENDU_INTEGRE } from './reportTemplates';
import { ErreurModeleStore } from './reportTemplatesStore';
import { geometrie, Geometrie } from './reportGeometrie';
import { dessinerChrome, dessinerFiligrane, dessinerMarqueApercu, ContexteBase } from './reportIdentite';
import { dessinerGarde, LogoIgnore } from './reportGarde';
import { sectionsDuModele } from './reportSectionsModele';

export type Diffusion = 'brouillon' | 'finale';

const LIBELLE_DIFFUSION: Record<Diffusion, string> = { brouillon: 'Brouillon', finale: 'Version finale' };
const distributionLabel = (d: any, diffusion: Diffusion): string =>
  (Number.isInteger(d?.interimNumber) ? `Rapport d'étape ${d.interimNumber}` : LIBELLE_DIFFUSION[diffusion]);

const objet = (v: unknown): Record<string, any> | null =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, any>) : null;

const chaine = (v: unknown): string => (typeof v === 'string' ? v : typeof v === 'number' && Number.isFinite(v) ? String(v) : '');

export function estPersonnalise(contenu: unknown): boolean {
  const c = objet(contenu);
  return !!c && c.rendu !== RENDU_INTEGRE;
}

export function verifierDiffusion(valeur: unknown, iaNonValidee: unknown): Diffusion {
  if (valeur === undefined || valeur === null || valeur === '') return 'brouillon';
  if (valeur !== 'brouillon' && valeur !== 'finale') {
    throw new ErreurModeleStore(400, 'diffusion_invalide', 'Diffusion attendue : brouillon ou finale');
  }
  if (valeur === 'finale') {
    const enAttente = Object.entries(objet(iaNonValidee) || {}).filter(([, v]) => v === true).map(([k]) => k);
    if (enAttente.length) {
      throw new ErreurModeleStore(409, 'passages_ia_non_valides', 'Des passages generes par IA ne sont pas valides', { sections: enAttente });
    }
  }
  return valeur;
}

function dateCourte(date: Date): string {
  const j = String(date.getUTCDate()).padStart(2, '0');
  const m = String(date.getUTCMonth() + 1).padStart(2, '0');
  return `${j}/${m}/${date.getUTCFullYear()} UTC`;
}

export function contexteDeBase(d: any, contenu: unknown, diffusion: Diffusion, maintenant: Date = d?.maintenant instanceof Date ? d.maintenant : new Date()): ContexteBase {
  const identite = objet(objet(contenu)?.identite);
  const cas = objet(d?.caseData) || {};
  return {
    structure: chaine(identite?.organisation) || chaine(d?.org),
    affaire: chaine(cas.case_number),
    version: chaine(d?.versionExport?.numero),
    date: dateCourte(maintenant),
    auteur: chaine(d?.generatedBy) || chaine(cas.investigator_name),
    diffusion: distributionLabel(d, diffusion),
  };
}

export function infosGarde(d: any, diffusion: Diffusion): Array<[string, string]> {
  const cas = objet(d?.caseData) || {};
  const infos: Array<[string, string]> = [
    ['Affaire', chaine(cas.case_number)],
    ['Analyste', chaine(cas.investigator_name) || chaine(d?.generatedBy)],
    ['Classification', chaine(d?.classification)],
    ['Diffusion', distributionLabel(d, diffusion)],
  ];
  const v = objet(d?.versionExport);
  if (v) {
    infos.push(['Version', `v${chaine(v.numero)} · ${chaine(v.id)} · ${chaine(v.hashAlgo) || 'sha256-c1'}`]);
    infos.push(['SHA-256', chaine(v.contentHash)]);
  }
  return infos.filter(([, valeur]) => valeur !== '');
}

export function ligneEmpreinte(versionExport: any): string | null {
  const v = objet(versionExport);
  if (!v) return null;
  return `Version v${chaine(v.numero)} · SHA-256 ${chaine(v.contentHash).slice(0, 16)}… · ${chaine(v.hashAlgo) || 'sha256-c1'} · ${chaine(v.id)}`;
}

function aDuTexte(valeur: unknown, profondeur = 0): boolean {
  if (profondeur > 12 || valeur === null || valeur === undefined) return false;
  if (typeof valeur === 'string') return valeur.trim() !== '';
  if (Array.isArray(valeur)) return valeur.some((v) => aDuTexte(v, profondeur + 1));
  const o = objet(valeur);
  if (!o) return false;
  if (estBlocSansTexte(o.type)) return true;
  for (const [cle, v] of Object.entries(o)) {
    if (cle === 'text' && typeof v === 'string' && v.trim() !== '') return true;
    if (typeof v === 'object' && aDuTexte(v, profondeur + 1)) return true;
  }
  return false;
}

export function sectionsVides(etat: unknown, contenu: unknown): string[] {
  const e = objet(etat);
  const blocs = objet(e?.blocs) || e || {};
  return sectionsDuModele(contenu)
    .filter((s) => s.reliee && s.obligatoire && !aDuTexte(blocs[s.cle]))
    .map((s) => s.cle);
}

export interface Ouverture { geo: Geometrie; ignores: LogoIgnore[] }

export function ouvrirRapport(doc: any, contenu: unknown, d: any, images: Map<string, Buffer>, diffusion: Diffusion, polices: { police?: string; policeGrasse?: string } = {}): Ouverture {
  const geo = geometrie(contenu);
  const ctx = { ...contexteDeBase(d, contenu, diffusion), page: '1', pages: '' };
  const { ignores } = dessinerGarde(doc, contenu, ctx, geo, {
    images,
    infos: infosGarde(d, diffusion),
    titreAffaire: chaine(d?.caseData?.title),
    ...polices,
  });
  return { geo, ignores };
}

export function fermerRapport(doc: any, contenu: unknown, d: any, opts: { geo: Geometrie; diffusion: Diffusion; annexesDes?: number; apercu?: boolean; police?: string; policeGrasse?: string; images?: Map<string, Buffer> }): { ignores: LogoIgnore[] } {
  const { ignores } = dessinerChrome(doc, contenu, contexteDeBase(d, contenu, opts.diffusion), opts.geo, {
    annexesDes: opts.annexesDes,
    empreinte: ligneEmpreinte(d?.versionExport),
    police: opts.police,
    policeGrasse: opts.policeGrasse,
    images: opts.images,
  });
  if (opts.diffusion === 'brouillon') {
    dessinerFiligrane(doc, objet(objet(objet(contenu)?.identite)?.filigrane), opts.geo, opts.policeGrasse ? { police: opts.policeGrasse } : {});
  }
  if (opts.apercu === true) dessinerMarqueApercu(doc, opts.geo);
  return { ignores };
}
