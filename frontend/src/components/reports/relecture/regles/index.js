import { dateVague } from './dateVague';
import { quantiteVague } from './quantiteVague';
import { passifSansActeur } from './passifSansActeur';
import { formulationAmbigue } from './formulationAmbigue';
import { syntheseLongue } from './syntheseLongue';
import { sigleNonDefini } from './sigleNonDefini';
import { interpretationSansConstat } from './interpretationSansConstat';

export const REGLES = [dateVague, quantiteVague, passifSansActeur, formulationAmbigue, syntheseLongue, sigleNonDefini, interpretationSansConstat];
