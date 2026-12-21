import { dateVague } from './dateVague';
import { quantiteVague } from './quantiteVague';
import { passifSansActeur } from './passifSansActeur';
import { formulationAmbigue } from './formulationAmbigue';
import { syntheseLongue } from './syntheseLongue';
import { sigleNonDefini } from './sigleNonDefini';
import { interpretationSansConstat } from './interpretationSansConstat';
import { incertitudeCommeFait } from './incertitudeCommeFait';
import { incoherenceSections } from './incoherenceSections';
import { heureDifferente } from './heureDifferente';
import { fuseauAbsent } from './fuseauAbsent';
import { fuseauxMelanges } from './fuseauxMelanges';
import { nomInconnu } from './nomInconnu';

export const REGLES = [dateVague, quantiteVague, passifSansActeur, formulationAmbigue, syntheseLongue, sigleNonDefini, interpretationSansConstat, incertitudeCommeFait, incoherenceSections];

export const REGLES_COHERENCE = [heureDifferente, fuseauAbsent, fuseauxMelanges, nomInconnu];

export const REGLES_COMPLETES = [...REGLES, ...REGLES_COHERENCE];
