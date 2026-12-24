const INTERDITS = new Set(['__proto__', 'prototype', 'constructor']);

const copie = (v) => (v === undefined ? undefined : JSON.parse(JSON.stringify(v)));

export function lireChemin(objet, chemin) {
  let v = objet;
  for (const k of chemin) {
    if (v === null || typeof v !== 'object' || !Object.prototype.hasOwnProperty.call(v, k)) return undefined;
    v = v[k];
  }
  return v;
}

function ecrireChemin(objet, chemin, valeur) {
  const racine = copie(objet);
  let v = racine;
  chemin.slice(0, -1).forEach((k, i) => {
    const isList = Number.isInteger(chemin[i + 1]);
    if (v[k] === null || typeof v[k] !== 'object' || Array.isArray(v[k]) !== isList) v[k] = isList ? [] : {};
    v = v[k];
  });
  v[chemin[chemin.length - 1]] = copie(valeur);
  return racine;
}

const cheminValide = (c) => Array.isArray(c) && c.length > 0
  && c.every((k) => (typeof k === 'string' && k !== '' && !INTERDITS.has(k)) || (Number.isInteger(k) && k >= 0));

export function etatInitial(revision) {
  return { numero: revision.numero, base: copie(revision.contenu), courant: copie(revision.contenu), journal: [] };
}

export function reduire(etat, action) {
  switch (action.type) {
    case 'modifier': {
      if (!cheminValide(action.chemin)) return etat;
      const avant = lireChemin(etat.courant, action.chemin);
      return {
        ...etat,
        courant: ecrireChemin(etat.courant, action.chemin, action.valeur),
        journal: [...etat.journal, { chemin: action.chemin.join('.'), avant, apres: action.valeur, libelle: action.libelle }],
      };
    }
    case 'annuler':
      return etatInitial({ numero: etat.numero, contenu: etat.base });
    case 'enregistre':
      return etatInitial(action.revision);
    default:
      return etat;
  }
}

export function modifications(etat) {
  const chemins = new Set(etat.journal.map((j) => j.chemin));
  let n = 0;
  for (const c of chemins) {
    const parts = c.split('.');
    if (JSON.stringify(lireChemin(etat.base, parts)) !== JSON.stringify(lireChemin(etat.courant, parts))) n += 1;
  }
  return n;
}

const HAUTEUR_DEFAUT = { entete: 15, pied: 12 };

export function normaliser(contenu) {
  const sortie = copie(contenu);
  const pages = sortie?.identite?.pages;
  if (!pages || typeof pages !== 'object') return sortie;
  for (const variante of Object.values(pages)) {
    if (!variante || typeof variante !== 'object') continue;
    for (const [bande, hauteur] of Object.entries(HAUTEUR_DEFAUT)) {
      const b = variante[bande];
      if (b && typeof b === 'object' && !Array.isArray(b) && typeof b.hauteur_mm !== 'number') b.hauteur_mm = hauteur;
    }
  }
  return sortie;
}
