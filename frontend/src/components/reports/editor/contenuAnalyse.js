import { reportsAPI } from '../../../utils/api';
import { enregistrerPurge } from '../../../utils/sessionExit';
import { blocAnalyseValide, estTypeAnalyse } from '../collab/blocAnalyse';

const DELAI_DEFAUT_S = 60;
const DELAI_MAX_S = 300;
export const CONTENUS_MAX = 500;
const contenus = new Map();

export const oublierContenus = () => contenus.clear();
enregistrerPurge(oublierContenus);

function retenir(k, promesse) {
  contenus.delete(k);
  contenus.set(k, promesse);
  while (contenus.size > CONTENUS_MAX) contenus.delete(contenus.keys().next().value);
}

const cle = (caseId, instantane) => `${caseId}|${instantane}`;

function delaiRetry(reponse) {
  const brut = reponse && reponse.headers ? reponse.headers['retry-after'] : undefined;
  const n = Number.parseInt(brut, 10);
  if (!Number.isFinite(n) || n < 1) return DELAI_DEFAUT_S;
  return Math.min(n, DELAI_MAX_S);
}

export function erreurAnalyse(e) {
  const r = e && e.response ? e.response : null;
  if (!r) return { code: 'reseau' };
  const code = r.data && typeof r.data.code === 'string' ? r.data.code : '';
  if (r.status === 404) return { code: 'introuvable' };
  if (r.status === 429) return { code: code === 'releve_en_cours' ? 'releve_en_cours' : 'limite', delai: delaiRetry(r) };
  if (r.status === 503) return { code: 'delai' };
  if (r.status === 409 && (code === 'releves_max' || code === 'matrices_max')) return { code };
  if (r.status === 413) return { code: 'trop_volumineux' };
  if (r.status === 400) return { code: 'entree_invalide' };
  return { code: 'reseau' };
}

const dejaClassee = (e) => e && typeof e === 'object' && typeof e.code === 'string' && !e.response;

const classer = (e) => (dejaClassee(e) ? e : erreurAnalyse(e));

export function attrsDepuisReleve(type, data) {
  if (!data || typeof data !== 'object') return null;
  const attrs = { type, instantane: data.instantane, empreinte: data.empreinte, releveLe: data.releveLe };
  return blocAnalyseValide(attrs) ? attrs : null;
}

export async function releverAnalyse(caseId, type, entree, signal) {
  const corps = entree === undefined ? { type } : { type, entree };
  let reponse;
  try {
    reponse = await reportsAPI.releverAnalyse(caseId, corps, { signal });
  } catch (e) {
    throw classer(e);
  }
  const data = reponse ? reponse.data : null;
  const attrs = attrsDepuisReleve(type, data);
  if (!attrs || !data.contenu || typeof data.contenu !== 'object') throw { code: 'reseau' };
  retenir(cle(caseId, attrs.instantane), Promise.resolve({ type, empreinte: attrs.empreinte, contenu: data.contenu }));
  return attrs;
}

export function lireContenu(caseId, instantane) {
  const k = cle(caseId, instantane);
  const connu = contenus.get(k);
  if (connu) return connu;
  const promesse = reportsAPI.lireAnalyse(caseId, instantane).then(
    ({ data }) => {
      if (!data || typeof data !== 'object' || !estTypeAnalyse(data.type) || !data.contenu || typeof data.contenu !== 'object') throw { code: 'illisible' };
      return { type: data.type, empreinte: data.empreinte, contenu: data.contenu };
    },
  ).catch((e) => {
    contenus.delete(k);
    throw classer(e);
  });
  retenir(k, promesse);
  return promesse;
}
