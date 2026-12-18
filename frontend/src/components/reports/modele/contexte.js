import { createContext, useContext } from 'react';

export const EditeurContexte = createContext(null);

export const useEditeur = () => useContext(EditeurContexte);

export const CHAMPS_DYNAMIQUES = ['structure', 'affaire', 'version', 'date', 'auteur', 'diffusion', 'page', 'pages'];

export const SECTIONS_DONNEES = [
  'summary', 'evidence', 'timeline', 'iocs', 'mitre', 'killchain', 'workflow', 'triage',
  'yara', 'threat_intel', 'bookmarks', 'hayabusa', 'sigma', 'custody', 'dfiq',
];
