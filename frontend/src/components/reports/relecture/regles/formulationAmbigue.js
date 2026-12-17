import { FORMULATION_AMBIGUE } from '../lexiques';
import { regleParExpressions } from '../outils';

export const formulationAmbigue = regleParExpressions('formulation_ambigue', ['fr', 'en'], FORMULATION_AMBIGUE);
