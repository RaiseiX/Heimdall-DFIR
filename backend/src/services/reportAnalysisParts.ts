// Content of a frozen analysis, shared by the PDF and Word renderers.
export type AnalysisPart =
  | { kind: 'line'; text: string; bold?: boolean; secondary?: boolean }
  | { kind: 'table'; headers: string[]; rows: unknown[][]; widths: number[] }
  | { kind: 'bars'; title: string; note: string; rows: Array<{ label: string; count: number }> };

const TITLES: Record<string, string> = {
  matrice_risque: 'Matrice des risques',
  attack: 'Techniques ATT&CK',
  chronologie: 'Chronologie des événements signalés',
  graphique: 'Niveaux de détection et gravité des IOC',
};
const ORIGINS: Record<string, string> = { etiquette: 'étiquette', sigma: 'Sigma', hayabusa: 'Hayabusa' };

const note = (text: string): AnalysisPart => ({ kind: 'line', text, secondary: true });
const heading = (text: string): AnalysisPart => ({ kind: 'line', text, bold: true });

export function readableUtc(iso: unknown): string | null {
  if (typeof iso !== 'string') return null;
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? null : `${d.toISOString().slice(0, 19).replace('T', ' ')} UTC`;
}

function riskMatrix(k: any): AnalysisPart[] {
  return [
    {
      kind: 'table',
      headers: ['Constat', 'Gravité', 'Impact', 'Score', 'Niveau'],
      rows: k.constats.map((x: any) => [x.libelle, x.gravite, x.impact, x.score, x.bande]),
      widths: [300, 72, 68, 60, 84],
    },
    note(k.formule),
    note(k.mention),
    note(`établie par ${k.auteur || 'auteur inconnu'}`),
  ];
}

function attack(k: any): AnalysisPart[] {
  return [
    heading('Techniques confirmées par un analyste'),
    k.confirmees.length === 0 ? note('Aucune technique confirmée par un analyste.') : {
      kind: 'table',
      headers: ['Technique', 'Nom', 'Tactique', 'Événements liés'],
      rows: k.confirmees.map((x: any) => [x.techniqueId, x.nom, x.tactique, x.evenements]),
      widths: [84, 220, 130, 100],
    },
    heading('Détections, non confirmées'),
    note("Étiquettes automatiques par type d'artefact et règles Sigma ou Hayabusa : à confirmer par un analyste."),
    k.detections.length === 0 ? note('Aucune détection enregistrée.') : {
      kind: 'table',
      headers: ['Origine', 'Technique', 'Source', 'Nombre'],
      rows: k.detections.map((x: any) => [ORIGINS[x.origine] || x.origine, x.techniqueId, x.source || '', x.nombre]),
      widths: [90, 90, 200, 76],
    },
    ...(k.tronque ? [note('liste tronquée')] : []),
  ];
}

function timeline(k: any): AnalysisPart[] {
  if (k.lignes.length === 0) return [note("Aucun événement signalé par l'analyste.")];
  const n = k.affichees;
  const s = (count: number): string => (count > 1 ? 's' : '');
  return [
    {
      kind: 'table',
      headers: ['Horodatage (UTC)', 'Hôte', 'Utilisateur', 'Description', 'Source'],
      rows: k.lignes.map((l: any) => [readableUtc(l.horodatage) || 'sans horodatage', l.hote, l.utilisateur, l.description, l.source]),
      widths: [130, 90, 96, 250, 80],
    },
    note(k.total > n ? `${n} événement${s(n)} affiché${s(n)} sur ${k.total}` : `${k.total} événement${s(k.total)} signalé${s(k.total)} par l'analyste`),
  ];
}

function levels(k: any): AnalysisPart[] {
  const byLevel = (l: any) => ({ label: l.niveau, count: l.nombre });
  return [
    { kind: 'bars', title: 'Niveaux Sigma', note: 'règles ayant au moins une correspondance, par niveau', rows: k.niveaux.sigma.map(byLevel) },
    { kind: 'bars', title: 'Niveaux Hayabusa', note: 'détections par niveau', rows: k.niveaux.hayabusa.map(byLevel) },
    { kind: 'bars', title: 'Gravité des IOC (0 à 10)', note: 'nombre d’indicateurs par gravité attribuée', rows: k.ioc.histogramme.map((l: any) => ({ label: String(l.gravite), count: l.nombre })) },
    note('échelles distinctes, non additionnées'),
  ];
}

const BODIES: Record<string, (content: any) => AnalysisPart[]> = { matrice_risque: riskMatrix, attack, chronologie: timeline, graphique: levels };

export function analysisParts(analysis: { type: string; contenu: unknown; releveLe?: unknown }): AnalysisPart[] {
  return [
    heading(TITLES[analysis.type]),
    ...BODIES[analysis.type](analysis.contenu),
    note(`relevé le ${readableUtc(analysis.releveLe) || 'date inconnue'}`),
  ];
}
