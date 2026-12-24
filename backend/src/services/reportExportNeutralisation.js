const {
  trouverIndicateurs,
  editionsNeutralisation,
  neutraliserTexte,
  neutraliserValeur,
  estDeConfiance,
} = require('./reportNeutralisation');
const { contenuValide, estTypeAnalyse } = require('./reportAnalysesModele');

const CLES_EXCLUES = /^(hash|md5|sha1|sha256|sha512|ssdeep|tlsh|imphash|[a-z0-9]+_hash|id|uuid|[a-z0-9]+_id|created_at|updated_at|deleted_at|[a-z0-9]+_at|timestamp|mime_type|content_type)$/i;
const CLES_TEXTE_MODELE = new Set(['organisation', 'classification', 'pied_texte', 'texte_brouillon', 'gauche', 'centre', 'droite', 'titre', 'sous_titre', 'texte_fixe']);
const CLES_MODELE_PASSEES = new Set(['logos', 'fond']);
const PROFONDEUR_MODELE_MAX = 12;
const TRONQUE = '[tronqué]';
const CLES_IGNOREES = new Set(['modeleContenu', 'versionExport', 'styleBlocs', 'images', 'activeSections', 'neutralisation', 'fabriqueDoc', 'blocs', 'noteBlocs', 'pdfInfo', 'distribution']);
const TYPES_IOC = new Set(['ip', 'domain', 'url', 'email']);
const INDICES = /[.:@。．｡]/;
const PROFONDEUR_MAX = 40;
const SEGMENTS_PDF_PRESERVES = /^(version_id|content_hash|hash_algo)=/;

const estSimple = (v) => {
  if (v === null || typeof v !== 'object') return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
};

function confianceVide() {
  return { domaines: [], plages: [] };
}

function creerContexte(confiance, exceptions) {
  const stats = { indicateurs: 0, exceptions: 0, liens_retires: 0 };
  const options = { confiance };

  const texte = (valeur) => {
    if (typeof valeur !== 'string' || !valeur || !INDICES.test(valeur)) return valeur;
    const trouves = trouverIndicateurs(valeur, options);
    if (!trouves.length) return valeur;
    stats.indicateurs += trouves.length;
    return neutraliserTexte(valeur, options);
  };

  const typee = (type, valeur) => {
    if (typeof valeur !== 'string' || !valeur) return valeur;
    if (estDeConfiance(type, valeur, confiance)) return valeur;
    stats.indicateurs += 1;
    return neutraliserTexte(neutraliserValeur(type, valeur), options);
  };

  return { stats, options, confiance, exceptions, texte, typee };
}

const porteTexte = (s) => s !== null && typeof s === 'object' && typeof s.text === 'string';
const estBriseur = (s) => !porteTexte(s) || Boolean(s.mention) || (typeof s.note === 'string' && s.note !== '');

function groupesException(spans, debut, fin, ctx) {
  const plages = [];
  if (!ctx.exceptions) return plages;
  let offset = 0;
  const parcours = [];
  for (let i = debut; i < fin; i++) {
    const s = spans[i];
    const valeur = s.neutralisation && typeof s.neutralisation.valeur === 'string' ? s.neutralisation.valeur : null;
    parcours.push({ valeur, debut: offset, fin: offset + s.text.length });
    offset += s.text.length;
  }
  let k = 0;
  while (k < parcours.length) {
    const v = parcours[k].valeur;
    if (v === null) { k++; continue; }
    let j = k;
    while (j + 1 < parcours.length && parcours[j + 1].valeur === v) j++;
    plages.push({ valeur: v, debut: parcours[k].debut, fin: parcours[j].fin });
    k = j + 1;
  }
  return plages;
}

function dernierIndex(liste, position, debutDe) {
  let bas = 0;
  let haut = liste.length - 1;
  let trouve = -1;
  while (bas <= haut) {
    const milieu = (bas + haut) >> 1;
    if (debutDe(liste[milieu]) <= position) {
      trouve = milieu;
      bas = milieu + 1;
    } else {
      haut = milieu - 1;
    }
  }
  return trouve;
}

function traiterSuite(spans, debut, fin, ctx) {
  const textes = [];
  for (let i = debut; i < fin; i++) textes.push(spans[i].text);
  const concat = textes.join('');
  if (!concat || !INDICES.test(concat)) return;
  const trouves = trouverIndicateurs(concat, ctx.options);
  if (!trouves.length) return;
  const exemptes = groupesException(spans, debut, fin, ctx).filter((g) => concat.slice(g.debut, g.fin) === g.valeur);
  const respectes = new Set();
  const dansException = (t) => {
    const k = dernierIndex(exemptes, t.debut, (g) => g.debut);
    return k >= 0 && t.fin <= exemptes[k].fin ? k : -1;
  };
  const exemptees = trouves.map((t) => dansException(t));
  exemptees.forEach((idx) => { if (idx >= 0) respectes.add(idx); });
  ctx.stats.exceptions += respectes.size;
  ctx.stats.indicateurs += exemptees.filter((idx) => idx < 0).length;
  const dansTrouveExempte = (index) => {
    const k = dernierIndex(trouves, index, (t) => t.debut);
    return k >= 0 && exemptees[k] >= 0 && index < trouves[k].fin;
  };
  const editions = editionsNeutralisation(concat, ctx.options).filter((e) => !dansTrouveExempte(e.index));
  if (!editions.length) return;
  const debuts = [];
  const fins = [];
  let off = 0;
  for (let i = debut; i < fin; i++) {
    debuts.push(off);
    off += spans[i].text.length;
    fins.push(off);
  }
  const parSpan = new Map();
  for (const e of editions) {
    const n = dernierIndex(debuts, e.index, (x) => x);
    if (n < 0 || e.index >= fins[n]) continue;
    if (!parSpan.has(n)) parSpan.set(n, []);
    parSpan.get(n).push({ ...e, index: e.index - debuts[n] });
  }
  for (const [n, liste] of parSpan) {
    let t = spans[debut + n].text;
    liste.sort((a, b) => b.index - a.index);
    for (const e of liste) t = t.slice(0, e.index) + e.remplacement + t.slice(e.index + e.longueur);
    spans[debut + n].text = t;
  }
}

function traiterLiens(spans, ctx) {
  const suffixes = [];
  let i = 0;
  while (i < spans.length) {
    const s = spans[i];
    const lien = porteTexte(s) && typeof s.link === 'string' ? s.link : null;
    if (!lien) { i++; continue; }
    let j = i;
    while (j + 1 < spans.length && porteTexte(spans[j + 1]) && spans[j + 1].link === lien) j++;
    const absolu = /^[a-z][a-z0-9+.-]*:/i.test(lien) || lien.startsWith('//');
    if (absolu && !estDeConfiance('url', lien, ctx.confiance)) {
      let visible = '';
      for (let k = i; k <= j; k++) visible += spans[k].text;
      for (let k = i; k <= j; k++) {
        delete spans[k].link;
        ctx.stats.liens_retires += 1;
      }
      if (visible.trim() !== lien.trim()) {
        suffixes.push([j, ` (${neutraliserTexte(neutraliserValeur('url', lien), ctx.options)})`]);
      }
    }
    i = j + 1;
  }
  return suffixes;
}

function traiterSpans(spans, ctx) {
  if (!Array.isArray(spans)) return spans;
  const copie = spans.map((s) => (s !== null && typeof s === 'object' ? { ...s } : s));
  const suffixes = traiterLiens(copie, ctx);
  let debut = -1;
  const clore = (fin) => {
    if (debut >= 0) traiterSuite(copie, debut, fin, ctx);
    debut = -1;
  };
  copie.forEach((s, i) => {
    if (estBriseur(s)) {
      clore(i);
      if (porteTexte(s) && s.mention) s.text = ctx.texte(s.text);
      if (s && typeof s.note === 'string' && s.note) s.note = ctx.texte(s.note);
      return;
    }
    if (debut < 0) debut = i;
  });
  clore(copie.length);
  for (const [j, suffixe] of suffixes) {
    copie[j].text += suffixe;
    ctx.stats.indicateurs += 1;
  }
  return copie;
}

function traiterBlocSource(bloc, ctx) {
  if (!bloc || typeof bloc !== 'object' || !estSimple(bloc.fige)) return bloc;
  const fige = { ...bloc.fige };
  switch (bloc.type) {
    case 'ioc': {
      const type = typeof fige.type === 'string' ? fige.type.toLowerCase() : '';
      fige.valeur = TYPES_IOC.has(type) ? ctx.typee(type, fige.valeur) : ctx.texte(fige.valeur);
      break;
    }
    case 'evenement':
      fige.description = ctx.texte(fige.description);
      fige.chemin = ctx.texte(fige.chemin);
      fige.hote = ctx.texte(fige.hote);
      fige.utilisateur = ctx.texte(fige.utilisateur);
      fige.source = ctx.texte(fige.source);
      break;
    case 'carnet':
      fige.titre = ctx.texte(fige.titre);
      fige.texte = ctx.texte(fige.texte);
      fige.auteur = ctx.texte(fige.auteur);
      break;
    case 'preuve':
      fige.nom = ctx.texte(fige.nom);
      break;
    case 'technique':
      fige.nom = ctx.texte(fige.nom);
      fige.techniqueId = ctx.texte(fige.techniqueId);
      fige.tactique = ctx.texte(fige.tactique);
      break;
    default:
      throw new Error('Type de bloc source non géré à l\'export');
  }
  return { ...bloc, fige };
}

function traiterBlocAnalyse(bloc, ctx) {
  const a = bloc && estSimple(bloc.analyse) ? bloc.analyse : null;
  if (!a || !estTypeAnalyse(a.type) || !estSimple(a.contenu) || (!ctx.analysesVerified && !contenuValide(a.type, a.contenu))) {
    throw new Error("Analyse figée absente ou invalide à l'export");
  }
  const contenu = JSON.parse(JSON.stringify(a.contenu));
  switch (a.type) {
    case 'matrice_risque':
      contenu.auteur = ctx.texte(contenu.auteur);
      for (const c of contenu.constats) c.libelle = ctx.texte(c.libelle);
      break;
    case 'chronologie':
      for (const l of contenu.lignes) {
        l.hote = ctx.texte(l.hote);
        l.utilisateur = ctx.texte(l.utilisateur);
        l.description = ctx.texte(l.description);
        l.source = ctx.texte(l.source);
      }
      break;
    case 'attack':
      for (const c of contenu.confirmees) {
        c.nom = ctx.texte(c.nom);
        c.techniqueId = ctx.texte(c.techniqueId);
      }
      break;
    case 'graphique':
      break;
    default:
      throw new Error("Type d'analyse non géré à l'export");
  }
  return { ...bloc, analyse: { ...a, contenu } };
}

function traiterBlocs(blocs, ctx) {
  if (!Array.isArray(blocs)) return blocs;
  return blocs.map((b) => {
    if (!b || typeof b !== 'object') return b;
    const sortie = { ...b };
    switch (b.type) {
      case 'paragraph':
      case 'heading':
        sortie.spans = traiterSpans(b.spans, ctx);
        break;
      case 'bulletList':
      case 'orderedList':
        sortie.items = Array.isArray(b.items) ? b.items.map((it) => traiterBlocs(it, ctx)) : b.items;
        break;
      case 'taskList':
        sortie.items = Array.isArray(b.items) ? b.items.map((it) => ({ ...it, blocs: traiterBlocs(it && it.blocs, ctx) })) : b.items;
        break;
      case 'blockquote':
        sortie.blocs = traiterBlocs(b.blocs, ctx);
        break;
      case 'callout':
        sortie.title = ctx.texte(b.title);
        sortie.blocs = traiterBlocs(b.blocs, ctx);
        break;
      case 'codeBlock':
        sortie.text = ctx.texte(b.text);
        break;
      case 'image':
        if (typeof b.legende === 'string') sortie.legende = ctx.texte(b.legende);
        break;
      case 'table':
        if (typeof b.legende === 'string') sortie.legende = ctx.texte(b.legende);
        sortie.rows = Array.isArray(b.rows)
          ? b.rows.map((r) => (r && typeof r === 'object' ? { ...r, cells: Array.isArray(r.cells) ? r.cells.map((c) => traiterSpans(c, ctx)) : r.cells } : r))
          : b.rows;
        break;
      case 'pageBreak':
      case 'removedPassage':
        break;
      case 'blocSource':
        sortie.bloc = traiterBlocSource(b.bloc, ctx);
        break;
      case 'blocAnalyse':
        sortie.analyse = traiterBlocAnalyse(b, ctx).analyse;
        break;
      default:
        throw new Error(`Type de bloc non géré à l'export : ${typeof b.type === 'string' ? b.type.slice(0, 40) : typeof b.type}`);
    }
    return sortie;
  });
}

function traiterIoc(ligne, ctx, profondeur) {
  const sortie = traiterValeur(ligne, null, ctx, profondeur);
  if (typeof ligne.value === 'string') {
    const type = typeof ligne.ioc_type === 'string' ? ligne.ioc_type.toLowerCase() : '';
    sortie.value = TYPES_IOC.has(type) ? ctx.typee(type, ligne.value) : ctx.texte(ligne.value);
  }
  return sortie;
}

function traiterValeur(v, cle, ctx, profondeur) {
  if (typeof v === 'string') return cle !== null && CLES_EXCLUES.test(cle) ? v : ctx.texte(v);
  if (v instanceof Date) return new Date(v.getTime());
  if (profondeur > PROFONDEUR_MAX) return TRONQUE;
  if (Array.isArray(v)) return v.map((x) => traiterValeur(x, cle, ctx, profondeur + 1));
  if (!estSimple(v)) return v;
  const sortie = {};
  for (const [k, x] of Object.entries(v)) sortie[k] = traiterValeur(x, k, ctx, profondeur + 1);
  return sortie;
}

function parcourirModele(v, ctx, profondeur) {
  if (profondeur > PROFONDEUR_MODELE_MAX) return v;
  if (Array.isArray(v)) return v.map((x) => parcourirModele(x, ctx, profondeur + 1));
  if (!estSimple(v)) return v;
  const sortie = {};
  for (const [k, x] of Object.entries(v)) {
    if (typeof x === 'string' && CLES_TEXTE_MODELE.has(k)) sortie[k] = ctx.texte(x);
    else if (CLES_MODELE_PASSEES.has(k) || x === null || typeof x !== 'object') sortie[k] = x;
    else sortie[k] = parcourirModele(x, ctx, profondeur + 1);
  }
  return sortie;
}

function neutraliserModeleContenu(contenu, confiance) {
  if (!estSimple(contenu)) return contenu;
  const ctx = creerContexte(confiance && typeof confiance === 'object' ? confiance : confianceVide(), true);
  const sortie = { ...contenu };
  for (const cle of ['identite', 'structure']) {
    if (contenu[cle] !== undefined) sortie[cle] = parcourirModele(contenu[cle], ctx, 0);
  }
  return sortie;
}

function traiterInfo(info, ctx) {
  const sortie = {};
  for (const [k, v] of Object.entries(info)) {
    if (typeof v !== 'string') { sortie[k] = v; continue; }
    if (k === 'Keywords') {
      sortie[k] = v.split('; ').map((seg) => (SEGMENTS_PDF_PRESERVES.test(seg) ? seg : ctx.texte(seg))).join('; ');
    } else {
      sortie[k] = ctx.texte(v);
    }
  }
  return sortie;
}

function preparerExportNeutralise(donnees, options = {}) {
  const confiance = options.confiance && typeof options.confiance === 'object' ? options.confiance : confianceVide();
  const ctx = creerContexte(confiance, options.exceptions !== false);
  ctx.analysesVerified = options.analysesVerified === true;
  const source = donnees && typeof donnees === 'object' ? donnees : {};
  const sortie = {};
  for (const [cle, valeur] of Object.entries(source)) {
    if (CLES_IGNOREES.has(cle)) {
      sortie[cle] = valeur;
    } else if (cle === 'iocs' && Array.isArray(valeur)) {
      sortie[cle] = valeur.map((l) => (estSimple(l) ? traiterIoc(l, ctx, 1) : traiterValeur(l, cle, ctx, 1)));
    } else {
      sortie[cle] = traiterValeur(valeur, cle, ctx, 0);
    }
  }
  if (source.blocs && typeof source.blocs === 'object') {
    sortie.blocs = {};
    for (const [nom, liste] of Object.entries(source.blocs)) sortie.blocs[nom] = traiterBlocs(liste, ctx);
  }
  if (source.noteBlocs !== undefined) sortie.noteBlocs = traiterBlocs(source.noteBlocs, ctx);
  if (estSimple(source.pdfInfo)) sortie.pdfInfo = traiterInfo(source.pdfInfo, ctx);
  sortie.neutralisation = { confiance: { domaines: [...(confiance.domaines || [])], plages: [...(confiance.plages || [])] } };
  return { donnees: sortie, stats: ctx.stats };
}

module.exports = { preparerExportNeutralise, neutraliserModeleContenu, CLES_EXCLUES, CLES_TEXTE_MODELE };
