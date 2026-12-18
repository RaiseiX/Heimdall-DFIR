import { QUANTITE_VAGUE } from '../lexiques';
import { regleParExpressions } from '../outils';

export const quantiteVague = regleParExpressions('quantite_vague', ['fr', 'en'], QUANTITE_VAGUE);
