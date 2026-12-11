import { SECTIONS_RAPPORT, NOTE_ANALYSTE } from '../reportWriting';

export const SECTIONS_EDITEUR = [...SECTIONS_RAPPORT, NOTE_ANALYSTE];

export const libelleSection = (k, cle) => (cle === NOTE_ANALYSTE ? k('note_analyste') : k(`section_${cle}`));
