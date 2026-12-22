import { TYPES_INSERABLES } from '../collab/blocSource';
import { TYPES_ANALYSE } from '../collab/blocAnalyse';

export const TABLE_PAR_DEFAUT = { rows: 3, cols: 3, withHeaderRow: true };

const normaliser = (s) => String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase();

const bloc = (appliquer) => (editor, plage) => {
  appliquer(editor.chain().focus().deleteRange(plage)).run();
};

export const COMMANDES = [
  { id: 'titre', cle: 'slash_cmd_titre', mots: ['heading'], agir: bloc((c) => c.setHeading({ level: 1 })) },
  { id: 'liste', cle: 'slash_cmd_liste', mots: ['puces', 'bullet'], agir: bloc((c) => c.toggleBulletList()) },
  { id: 'taches', cle: 'liste_taches', mots: ['todo', 'checklist'], agir: bloc((c) => c.toggleTaskList()) },
  { id: 'tableau', cle: 'tableau', mots: ['table'], agir: bloc((c) => c.insertTable(TABLE_PAR_DEFAUT)) },
  { id: 'code', cle: 'bloc_code', mots: [], agir: bloc((c) => c.toggleCodeBlock()) },
  { id: 'citation', cle: 'citation', mots: ['quote'], agir: bloc((c) => c.toggleBlockquote()) },
  {
    id: 'carnet',
    cle: 'carnet_entree',
    mots: ['notebook'],
    agir: (editor, plage, contexte) => {
      editor.chain().focus().deleteRange(plage).run();
      contexte.onCarnet();
    },
  },
  {
    id: 'source',
    cle: 'source',
    mots: [],
    agir: (editor, plage, contexte) => {
      editor.chain().focus().deleteRange(plage).run();
      contexte.onLien(null);
    },
  },
  {
    id: 'note',
    cle: 'note',
    mots: ['footnote', 'bas de page'],
    agir: (editor, plage, contexte) => {
      editor.chain().focus().deleteRange(plage).run();
      if (contexte.onNote) contexte.onNote(null);
    },
  },
  {
    id: 'restrict',
    cle: 'slash_cmd_restrict',
    mots: ['restrict', 'tlp', 'audience'],
    agir: (editor, plage, contexte) => {
      editor.chain().focus().deleteRange(plage).run();
      if (contexte.onRestrict) contexte.onRestrict();
    },
  },
  { id: 'constat', cle: 'repere_constat', mots: ['fact', 'finding'], agir: bloc((c) => c.definirNature('constat')) },
  { id: 'interpretation', cle: 'repere_interpretation', mots: ['interpretation'], agir: bloc((c) => c.definirNature('interpretation')) },
  { id: 'hypothese', cle: 'repere_hypothese', mots: ['hypothesis'], agir: bloc((c) => c.definirNature('hypothese')) },
];

const MOTS_BLOC = {
  ioc: ['indicateur', 'indicator'],
  evenement: ['event', 'timeline'],
  preuve: ['evidence', 'hash', 'empreinte'],
  technique: ['attack', 'mitre'],
  carnet: ['notebook'],
};

export const COMMANDES_BLOC = TYPES_INSERABLES.map((type) => ({
  id: `bloc_${type}`,
  cle: `bloc_${type}`,
  type,
  bloc: true,
  mots: [type, ...MOTS_BLOC[type]],
  agir: (editor, plage, contexte) => {
    editor.chain().focus().deleteRange(plage).run();
    if (contexte.onBloc) contexte.onBloc(type);
  },
}));

const MOTS_ANALYSE = {
  matrice_risque: ['risques', 'risque', 'gravite', 'impact', 'risk'],
  attack: ['attack', 'mitre', 'matrice'],
  chronologie: ['chronologie', 'timeline', 'attaque'],
  graphique: ['graphique', 'detections', 'sigma', 'hayabusa', 'chart'],
};

export const COMMANDES_ANALYSE = TYPES_ANALYSE.map((type) => ({
  id: `analyse_${type}`,
  cle: `analyse_${type}`,
  type,
  bloc: true,
  analyse: true,
  mots: MOTS_ANALYSE[type],
  agir: (editor, plage, contexte) => {
    editor.chain().focus().deleteRange(plage).run();
    if (contexte.onBloc) contexte.onBloc(type);
  },
}));

COMMANDES.push(...COMMANDES_BLOC, ...COMMANDES_ANALYSE);

export function filtrerCommandes(commandes, requete) {
  const q = normaliser(requete);
  if (!q) return commandes;
  return commandes.filter((c) => normaliser(c.libelle).includes(q) || c.mots.some((m) => normaliser(m).includes(q)));
}
