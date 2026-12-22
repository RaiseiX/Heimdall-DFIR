import { reportsAPI } from '../../../utils/api';
import { enregistrerPurge } from '../../../utils/sessionExit';

export const DELAI_LOT_MS = 150;
export const LOT_MAX = 100;
export const VALIDITE_MS = 30_000;
export const MEMOIRE_MAX = 500;
const STATUTS = new Set(['a_jour', 'modifiee', 'supprimee']);

const dossiers = new Map();
const memoire = new Map();

function retenir(k, valeur) {
  memoire.delete(k);
  memoire.set(k, valeur);
  while (memoire.size > MEMOIRE_MAX) memoire.delete(memoire.keys().next().value);
}

const cleBloc = (b) => `${b.type}|${JSON.stringify(b.ref)}|${b.empreinte}`;

function dossier(caseId) {
  let d = dossiers.get(caseId);
  if (!d) {
    d = { attente: new Map(), minuteur: null };
    dossiers.set(caseId, d);
  }
  return d;
}

async function envoyer(caseId, lot) {
  const entrees = [...lot.values()];
  for (let i = 0; i < entrees.length; i += LOT_MAX) {
    const tranche = entrees.slice(i, i + LOT_MAX);
    try {
      const { data } = await reportsAPI.fraicheurBlocs(caseId, tranche.map((e) => ({ type: e.bloc.type, ref: e.bloc.ref, empreinte: e.bloc.empreinte })));
      const statuts = data && Array.isArray(data.statuts) ? data.statuts : null;
      if (!statuts || statuts.length !== tranche.length || !statuts.every((s) => STATUTS.has(s))) throw new Error('reponse');
      tranche.forEach((e, j) => {
        retenir(`${caseId}|${e.cle}`, { statut: statuts[j], t: Date.now() });
        e.promesses.forEach((p) => p.resolve(statuts[j]));
      });
    } catch (erreur) {
      tranche.forEach((e) => e.promesses.forEach((p) => p.reject(erreur)));
    }
  }
}

function vider(caseId) {
  const d = dossier(caseId);
  const lot = d.attente;
  d.attente = new Map();
  d.minuteur = null;
  if (lot.size > 0) envoyer(caseId, lot);
}

export function verifierFraicheur(caseId, bloc, { forcer = false } = {}) {
  if (bloc.type === 'carnet') return Promise.resolve('a_jour');
  const cle = cleBloc(bloc);
  if (!forcer) {
    const connu = memoire.get(`${caseId}|${cle}`);
    if (connu && Date.now() - connu.t < VALIDITE_MS) return Promise.resolve(connu.statut);
  }
  return new Promise((resolve, reject) => {
    const d = dossier(caseId);
    let entree = d.attente.get(cle);
    if (!entree) {
      entree = { cle, bloc, promesses: [] };
      d.attente.set(cle, entree);
    }
    entree.promesses.push({ resolve, reject });
    if (d.minuteur === null) d.minuteur = setTimeout(() => vider(caseId), DELAI_LOT_MS);
  });
}

export function reinitialiserFraicheur() {
  dossiers.forEach((d) => { if (d.minuteur !== null) clearTimeout(d.minuteur); });
  dossiers.clear();
  memoire.clear();
}

enregistrerPurge(reinitialiserFraicheur);
