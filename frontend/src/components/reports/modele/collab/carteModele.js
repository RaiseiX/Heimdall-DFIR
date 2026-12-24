const RE_CLE_SECTION = /^[a-z0-9_]{1,40}$/;
const CHAMPS_SECTION = ['titre', 'texte_fixe', 'obligatoire', 'editable', 'starter_text'];
const RACINES = ['structure', 'style', 'identite', 'neutralisation'];
const INTERDITS = new Set(['__proto__', 'prototype', 'constructor']);
const PREFIXE_SECTION = 'structure.section.';
const CLE_ORDRE = 'structure.sections';

const V = '(?:garde|corps|annexes)';
const B = '(?:entete|pied)';
const ATOMIQUES = [
  /^structure\.sections_donnees$/,
  /^structure\.blocks$/,
  /^style\.palette$/,
  /^neutralisation\.confiance\.(?:domaines|plages)$/,
  new RegExp(`^identite\\.pages\\.${V}\\.logos$`),
  new RegExp(`^identite\\.pages\\.${V}\\.${B}\\.(?:fond|texte)$`),
  new RegExp(`^identite\\.pages\\.${V}\\.garde\\.fond$`),
];
const FEUILLES = [
  /^structure\.sections$/,
  /^structure\.sections_donnees$/,
  /^structure\.blocks$/,
  /^style\.page\.format$/,
  /^style\.page\.marges_mm\.(?:haut|bas|gauche|droite)$/,
  /^style\.polices\.(?:corps|titres|mono)$/,
  /^style\.corps\.(?:taille_pt|interligne|couleur)$/,
  /^style\.titres\.h[123]\.(?:taille_pt|couleur|graisse)$/,
  /^style\.palette$/,
  /^style\.accent$/,
  /^neutralisation\.confiance\.(?:domaines|plages)$/,
  /^identite\.(?:organisation|classification|pied_texte)$/,
  new RegExp(`^identite\\.pages\\.${V}\\.logos$`),
  new RegExp(`^identite\\.pages\\.${V}\\.${B}\\.(?:hauteur_mm|filet_pt|fond|texte)$`),
  new RegExp(`^identite\\.pages\\.${V}\\.${B}\\.zones\\.(?:gauche|centre|droite)$`),
  new RegExp(`^identite\\.pages\\.${V}\\.garde\\.(?:titre|sous_titre|bloc_affaire|fond)$`),
  /^identite\.filigrane\.(?:texte_brouillon|opacite)$/,
];
const RE_CHAMP_SECTION = new RegExp(`^structure\\.section\\.([a-z0-9_]{1,40})\\.(${CHAMPS_SECTION.join('|')})$`);

const estObjet = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const copie = (v) => (v === undefined ? undefined : JSON.parse(JSON.stringify(v)));
const egal = (a, b) => JSON.stringify(a) === JSON.stringify(b);

export function cleAutorisee(cle) {
  if (typeof cle !== 'string' || cle === '') return false;
  if (RE_CHAMP_SECTION.test(cle)) return true;
  return FEUILLES.some((re) => re.test(cle));
}

const estAtomique = (cle) => ATOMIQUES.some((re) => re.test(cle));

function sectionValide(s) {
  return estObjet(s) && typeof s.cle === 'string' && RE_CLE_SECTION.test(s.cle);
}

function champsSection(sortie, s) {
  for (const champ of CHAMPS_SECTION) {
    if (s[champ] !== undefined) sortie[`${PREFIXE_SECTION}${s.cle}.${champ}`] = s[champ];
  }
}

function aplatirStructure(structure, sortie) {
  if (!estObjet(structure)) return;
  if (Array.isArray(structure.sections)) {
    const ordre = [];
    for (const s of structure.sections) {
      if (!sectionValide(s) || ordre.includes(s.cle)) continue;
      ordre.push(s.cle);
      champsSection(sortie, s);
    }
    sortie[CLE_ORDRE] = ordre;
  }
  if (structure.sections_donnees !== undefined) sortie['structure.sections_donnees'] = copie(structure.sections_donnees);
  if (structure.blocks !== undefined) sortie['structure.blocks'] = copie(structure.blocks);
}

function visiter(valeur, segments, sortie) {
  const cle = segments.join('.');
  if (cle === 'structure') {
    aplatirStructure(valeur, sortie);
    return;
  }
  if (valeur === undefined) return;
  if (estAtomique(cle) || !estObjet(valeur)) {
    sortie[cle] = copie(valeur);
    return;
  }
  for (const [k, v] of Object.entries(valeur)) {
    if (INTERDITS.has(k)) continue;
    visiter(v, [...segments, k], sortie);
  }
}

export function aplatir(contenu) {
  const sortie = {};
  if (!estObjet(contenu)) return sortie;
  for (const racine of RACINES) {
    if (contenu[racine] !== undefined) visiter(contenu[racine], [racine], sortie);
  }
  return sortie;
}

function poser(objet, segments, valeur) {
  let v = objet;
  for (const k of segments.slice(0, -1)) {
    if (!estObjet(v[k])) v[k] = {};
    v = v[k];
  }
  v[segments[segments.length - 1]] = valeur;
}

export function reconstituer(carte, { format, version, rendu } = {}) {
  const contenu = { format, version };
  if (rendu !== undefined) contenu.rendu = rendu;
  contenu.structure = {};
  const possede = (c) => Object.prototype.hasOwnProperty.call(carte, c);
  if (possede(CLE_ORDRE) && Array.isArray(carte[CLE_ORDRE])) {
    contenu.structure.sections = carte[CLE_ORDRE].filter((c) => typeof c === 'string' && RE_CLE_SECTION.test(c)).map((cle) => {
      const s = { cle };
      for (const champ of CHAMPS_SECTION) {
        const k = `${PREFIXE_SECTION}${cle}.${champ}`;
        if (possede(k) && carte[k] !== undefined) s[champ] = copie(carte[k]);
      }
      return s;
    });
  }
  for (const [cle, valeur] of Object.entries(carte)) {
    if (cle === CLE_ORDRE || RE_CHAMP_SECTION.test(cle) || !cleAutorisee(cle) || valeur === undefined) continue;
    poser(contenu, cle.split('.'), copie(valeur));
  }
  return contenu;
}

function cheminValide(chemin) {
  return Array.isArray(chemin) && chemin.length > 0
    && chemin.every((k) => (typeof k === 'string' && k !== '' && !k.includes('.') && !INTERDITS.has(k)) || (Number.isInteger(k) && k >= 0));
}

function lireOrdre(carte) {
  const o = carte.get(CLE_ORDRE);
  return Array.isArray(o) ? [...o] : [];
}

function poserCle(carte, cle, valeur) {
  if (valeur === undefined) {
    if (carte.has(cle)) carte.delete(cle);
    return;
  }
  if (!carte.has(cle) || !egal(carte.get(cle), valeur)) carte.set(cle, copie(valeur));
}

function purgerSection(carte, cle) {
  for (const champ of CHAMPS_SECTION) poserCle(carte, `${PREFIXE_SECTION}${cle}.${champ}`, undefined);
}

function ecrireSection(carte, s) {
  for (const champ of CHAMPS_SECTION) poserCle(carte, `${PREFIXE_SECTION}${s.cle}.${champ}`, s[champ]);
}

function ecrireOrdre(carte, ordre) {
  if (!egal(carte.get(CLE_ORDRE), ordre)) carte.set(CLE_ORDRE, ordre);
}

function ecrireSections(carte, liste) {
  if (!Array.isArray(liste)) return;
  const ordre = [];
  const gardees = [];
  for (const s of liste) {
    if (!sectionValide(s) || ordre.includes(s.cle)) continue;
    ordre.push(s.cle);
    gardees.push(s);
  }
  for (const cle of lireOrdre(carte)) if (!ordre.includes(cle)) purgerSection(carte, cle);
  for (const cle of [...carte.keys()]) {
    const m = RE_CHAMP_SECTION.exec(cle);
    if (m && !ordre.includes(m[1])) carte.delete(cle);
  }
  for (const s of gardees) ecrireSection(carte, s);
  ecrireOrdre(carte, ordre);
}

function ecrireUneSection(carte, index, valeur) {
  const ordre = lireOrdre(carte);
  if (index > ordre.length) return;
  if (valeur === undefined) {
    if (index >= ordre.length) return;
    const [retiree] = ordre.splice(index, 1);
    purgerSection(carte, retiree);
    ecrireOrdre(carte, ordre);
    return;
  }
  if (!sectionValide(valeur)) return;
  if (ordre.some((c, i) => c === valeur.cle && i !== index)) return;
  const ancienne = ordre[index];
  if (ancienne !== undefined && ancienne !== valeur.cle) purgerSection(carte, ancienne);
  ordre[index] = valeur.cle;
  ecrireSection(carte, valeur);
  ecrireOrdre(carte, ordre);
}

function ecrireChampSection(carte, index, champ, valeur) {
  if (!CHAMPS_SECTION.includes(champ)) return;
  const cle = lireOrdre(carte)[index];
  if (cle === undefined) return;
  poserCle(carte, `${PREFIXE_SECTION}${cle}.${champ}`, valeur);
}

function supprimerSous(carte, prefixe) {
  for (const cle of [...carte.keys()]) {
    if (cle === prefixe || cle.startsWith(`${prefixe}.`)) carte.delete(cle);
  }
}

function ecrireSousValeurAtomique(carte, segments, valeur) {
  for (let i = 1; i < segments.length; i += 1) {
    const prefixe = segments.slice(0, i).join('.');
    if (!estAtomique(prefixe)) continue;
    const reste = segments.slice(i);
    const base = carte.has(prefixe) ? copie(carte.get(prefixe)) : (Number.isInteger(reste[0]) ? [] : {});
    const tampon = { v: base };
    const chemin = ['v', ...reste];
    let parent = tampon;
    for (let j = 0; j < chemin.length - 1; j += 1) {
      const k = chemin[j];
      if (parent[k] === null || typeof parent[k] !== 'object') parent[k] = Number.isInteger(chemin[j + 1]) ? [] : {};
      parent = parent[k];
    }
    const dernier = chemin[chemin.length - 1];
    if (valeur === undefined) {
      if (Array.isArray(parent) && Number.isInteger(dernier)) parent.splice(dernier, 1);
      else delete parent[dernier];
    } else {
      parent[dernier] = copie(valeur);
    }
    poserCle(carte, prefixe, tampon.v);
    return true;
  }
  return false;
}

function ecrireChemin(carte, segments, valeur) {
  if (segments[0] === 'structure' && segments[1] === 'sections' && segments.length >= 2) {
    if (segments.length === 2) { ecrireSections(carte, valeur); return; }
    if (Number.isInteger(segments[2])) {
      if (segments.length === 3) ecrireUneSection(carte, segments[2], valeur);
      else if (segments.length === 4) ecrireChampSection(carte, segments[2], segments[3], valeur);
      return;
    }
    return;
  }
  if (ecrireSousValeurAtomique(carte, segments, valeur)) return;
  if (segments.some((k) => Number.isInteger(k))) return;
  const cle = segments.join('.');
  if (valeur === undefined) {
    supprimerSous(carte, cle);
    return;
  }
  if (cleAutorisee(cle) && (estAtomique(cle) || !estObjet(valeur))) {
    poserCle(carte, cle, valeur);
    return;
  }
  if (!estObjet(valeur)) return;
  const sortie = {};
  visiter(valeur, segments, sortie);
  const cles = Object.keys(sortie).filter(cleAutorisee);
  supprimerSous(carte, cle);
  for (const c of cles) poserCle(carte, c, sortie[c]);
}

export function ecrire(carte, chemin, valeur, origine) {
  if (!cheminValide(chemin)) return;
  const executer = () => ecrireChemin(carte, chemin, valeur);
  if (carte.doc && typeof carte.doc.transact === 'function') carte.doc.transact(executer, origine);
  else executer();
}

export function cleChamp(contenu, chemin) {
  if (!Array.isArray(chemin) || chemin.length === 0) return null;
  let segments = chemin;
  if (chemin[0] === 'structure' && chemin[1] === 'sections' && Number.isInteger(chemin[2])) {
    const section = contenu?.structure?.sections?.[chemin[2]];
    if (!sectionValide(section) || chemin.length !== 4) return null;
    segments = ['structure', 'section', section.cle, chemin[3]];
  }
  const cles = segments.map(String);
  for (let i = 1; i <= cles.length; i += 1) {
    const prefixe = cles.slice(0, i).join('.');
    if (estAtomique(prefixe)) return prefixe;
  }
  const cle = cles.join('.');
  return cleAutorisee(cle) ? cle : null;
}
