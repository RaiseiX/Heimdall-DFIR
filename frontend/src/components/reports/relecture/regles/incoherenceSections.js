import { GRAVITE, GRAVITE_MOTS_MAX, NOMS_COMPTES, MOTS_LIAISON, EVENEMENTS, MOIS } from '../lexiques';
import { CLE_MESSAGE, compiler, correspondances, motif } from '../outils';

const ID = 'incoherence_sections';
const LANGUES = ['fr', 'en'];
const MOT = "[\\p{L}'’-]+";
const BORNE_GAUCHE = '(?<![\\p{L}\\p{N}_])';
const BORNE_DROITE = '(?![\\p{L}\\p{N}_])';

const sansAccent = (texte) => texte.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase();
const espaces = (texte) => texte.toLowerCase().replace(/\s+/g, ' ');
const alternance = (liste) => [...liste].sort((a, b) => b.length - a.length).map(motif).join('|');

const modeles = {};
LANGUES.forEach((langue) => {
  const niveaux = Object.keys(GRAVITE[langue].niveaux);
  const noms = Object.keys(NOMS_COMPTES[langue]);
  const mois = Object.keys(MOIS[langue]);
  const moisAccents = langue === 'fr'
    ? 'janvier|f[ée]vrier|mars|avril|mai|juin|juillet|ao[uû]t|septembre|octobre|novembre|d[ée]cembre'
    : mois.join('|');
  modeles[langue] = {
    gravite: new RegExp(`${BORNE_GAUCHE}(${alternance(GRAVITE[langue].mots)})((?:\\s+${MOT}){0,${GRAVITE_MOTS_MAX}}?)\\s+(${alternance(niveaux)})${BORNE_DROITE}`, 'giu'),
    quantite: new RegExp(`(?<![\\p{L}\\p{N}_./,:\\-])(\\d+)\\s+(${alternance(noms)})${BORNE_DROITE}(?:\\s+(\\p{L}${MOT.slice(0, -1)}*))?`, 'giu'),
    evenement: compiler(EVENEMENTS[langue]),
    dateIso: /(?<![\p{N}./,:-])(\d{4})-(\d{2})-(\d{2})(?![\p{N}])/gu,
    dateNumerique: /(?<![\p{N}./,:-])(\d{1,2})[/.](\d{1,2})[/.](\d{4})(?![\p{N}])/gu,
    dateJourMois: new RegExp(`${BORNE_GAUCHE}(\\d{1,2})(?:er|st|nd|rd|th)?\\s+(${moisAccents})\\s+(\\d{4})${BORNE_DROITE}`, 'giu'),
    dateMoisJour: langue === 'en'
      ? new RegExp(`${BORNE_GAUCHE}(${moisAccents})\\s+(\\d{1,2})(?:st|nd|rd|th)?,?\\s+(\\d{4})${BORNE_DROITE}`, 'giu')
      : null,
  };
});

const normaliserSuffixe = (mot) => mot.toLowerCase().replace(/s$/, '').replace(/e$/, '').replace(/s$/, '');

function dateIso(annee, mois, jour) {
  const a = Number(annee);
  const m = Number(mois);
  const j = Number(jour);
  if (m < 1 || m > 12 || j < 1 || j > 31) return null;
  const d = new Date(Date.UTC(a, m - 1, j));
  if (d.getUTCFullYear() !== a || d.getUTCMonth() !== m - 1 || d.getUTCDate() !== j) return null;
  return `${String(a).padStart(4, '0')}-${String(m).padStart(2, '0')}-${String(j).padStart(2, '0')}`;
}

function gravites(contexte, phrase, resultat) {
  const m = GRAVITE[contexte.langue];
  correspondances(modeles[contexte.langue].gravite, phrase.texte).forEach((x) => {
    const niveau = m.niveaux[sansAccentNiveau(m.niveaux, x[3])];
    if (niveau === undefined) return;
    resultat.push({
      famille: 'gravite', cle: 'gravite', valeur: String(niveau), texte: x[0], debut: phrase.debut + x.index, fin: phrase.debut + x.index + x[0].length,
    });
  });
}

function sansAccentNiveau(niveaux, mot) {
  const bas = mot.toLowerCase();
  if (bas in niveaux) return bas;
  return Object.keys(niveaux).find((cle) => sansAccent(cle) === sansAccent(bas));
}

function quantites(contexte, phrase, resultat) {
  const noms = NOMS_COMPTES[contexte.langue];
  correspondances(modeles[contexte.langue].quantite, phrase.texte).forEach((x) => {
    const nom = noms[espaces(x[2])];
    if (!nom) return;
    let qualificatif = '';
    if (x[3]) {
      const premier = x[3].toLowerCase().split(/['’]/)[0];
      if (MOTS_LIAISON[contexte.langue].has(premier)) return;
      qualificatif = contexte.langue === 'fr' ? normaliserSuffixe(x[3]) : x[3].toLowerCase();
    }
    resultat.push({
      famille: 'quantite', cle: `${nom} ${qualificatif}`.trim(), valeur: String(Number(x[1])), texte: x[0], debut: phrase.debut + x.index, fin: phrase.debut + x.index + x[0].length,
    });
  });
}

function datesDe(contexte, texte) {
  const m = modeles[contexte.langue];
  const mois = MOIS[contexte.langue];
  const trouvees = [];
  const ajouter = (x, iso) => {
    if (iso) trouvees.push({ iso, debut: x.index, fin: x.index + x[0].length, texte: x[0] });
  };
  correspondances(m.dateIso, texte).forEach((x) => ajouter(x, dateIso(x[1], x[2], x[3])));
  correspondances(m.dateNumerique, texte).forEach((x) => ajouter(x, dateIso(x[3], x[2], x[1])));
  correspondances(m.dateJourMois, texte).forEach((x) => ajouter(x, dateIso(x[3], mois[sansAccent(x[2])], x[1])));
  if (m.dateMoisJour) correspondances(m.dateMoisJour, texte).forEach((x) => ajouter(x, dateIso(x[3], mois[sansAccent(x[1])], x[2])));
  return trouvees;
}

const distance = (a, b) => {
  if (b.debut >= a.fin) return b.debut - a.fin;
  if (a.debut >= b.fin) return a.debut - b.fin;
  return 0;
};

function evenements(contexte, phrase, resultat) {
  const dates = datesDe(contexte, phrase.texte);
  if (!dates.length) return;
  correspondances(modeles[contexte.langue].evenement, phrase.texte).forEach((x) => {
    const evenement = { debut: x.index, fin: x.index + x[0].length };
    const proche = dates.reduce((meilleure, d) => (!meilleure || distance(evenement, d) < distance(evenement, meilleure) ? d : meilleure), null);
    resultat.push({
      famille: 'date', cle: espaces(x[0]), valeur: proche.iso, texte: proche.texte, debut: phrase.debut + proche.debut, fin: phrase.debut + proche.fin,
    });
  });
}

export const incoherenceSections = {
  id: ID,
  langues: LANGUES,
  portee: 'rapport',
  verifierRapport(contextes) {
    const groupes = new Map();
    contextes.forEach((contexte) => {
      if (!modeles[contexte.langue]) return;
      contexte.phrases.forEach((phrase) => {
        const trouvees = [];
        gravites(contexte, phrase, trouvees);
        quantites(contexte, phrase, trouvees);
        evenements(contexte, phrase, trouvees);
        trouvees.forEach((o) => {
          const cle = `${contexte.langue}|${o.famille}|${o.cle}`;
          if (!groupes.has(cle)) groupes.set(cle, []);
          groupes.get(cle).push({ ...o, section: contexte.section });
        });
      });
    });
    const resultat = [];
    groupes.forEach((liste) => {
      const reference = liste[0];
      liste.slice(1).forEach((o) => {
        if (o.section === reference.section || o.valeur === reference.valeur) return;
        resultat.push({
          section: o.section,
          debut: o.debut,
          fin: o.fin,
          message: { cle: CLE_MESSAGE(ID), params: { valeur: o.texte, reference: reference.texte, section: reference.section } },
        });
      });
    });
    return resultat;
  },
};
