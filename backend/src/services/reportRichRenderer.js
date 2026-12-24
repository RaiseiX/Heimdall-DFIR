'use strict';
const { MX, CW, geoDe, INK, SUB, FAINT, HAIR, PANEL, F, FB, FI, FBI, FM, FMB } = require('./reportPdfTheme');
const crypto = require('crypto');
const { nettoyerTexteUnicode } = require('./reportTexte');
const { validerImage, LIMITES_CAPTURE } = require('./reportIdentite');
const { estDeConfiance } = require('./reportNeutralisation');
const { contenuStructureValide } = require('./reportAnalysesModele');

const PAGES_MAX = 200;
const IMAGES_DESSINEES_MAX = 100;
const HAUTEUR_CADRE_IMAGE = 56;
const TAILLE_MENTION_IMAGE = 7;
const RE_SHA256 = /^[0-9a-f]{64}$/;
const images = new WeakMap();
const usages = new WeakMap();
const empreintesOctets = new WeakMap();
const validations = new WeakMap();

const TAILLE_NOTE = 7.5;
const FILET_NOTE = 8;
const LARGEUR_FILET_NOTE = 60;
const PART_RESERVE_NOTES = 0.6;
const PLACEHOLDER_APPEL = '000';
const etats = new WeakMap();

function indexPage(doc) {
  return doc._pageBufferStart + doc._pageBuffer.lastIndexOf(doc.page);
}

function etatStructure(doc) {
  let e = etats.get(doc);
  if (!e) {
    e = {
      reglages: {}, reperes: null, mesure: false, section: null, titres: [0, 0, 0],
      compteur: 0, numeros: new WeakMap(), notes: new Map(), enAttente: 0, attente: new Map(), reserveActive: false,
    };
    etats.set(doc, e);
  }
  return e;
}

function plafondNotes(doc) {
  const g = geoDe(doc);
  return (g.BOTTOM - g.TOP) * PART_RESERVE_NOTES;
}

function reserveDePage(doc, e, index) {
  const entree = e.notes.get(index);
  const places = entree ? entree.hauteur : 0;
  const attente = index === indexPage(doc) ? e.enAttente : 0;
  if (!places && !attente) return 0;
  return Math.min(FILET_NOTE + places + attente, plafondNotes(doc));
}

function activerReserve(doc, e) {
  if (e.reserveActive) return;
  e.reserveActive = true;
  Object.defineProperty(doc, 'heimdallReserveBas', { configurable: true, get() { return reserveDePage(doc, e, indexPage(doc)); } });
}

function ensure(doc, h) {
  const g = geoDe(doc);
  const reserve = doc.heimdallReserveBas || 0;
  if (doc.y + h > g.BOTTOM - reserve) { doc.addPage(); doc.y = g.TOP; }
}

function configurerStructure(doc, { reglages, reperes, mesure }) {
  const e = etatStructure(doc);
  e.reglages = reglages || {};
  e.reperes = reperes || null;
  e.mesure = mesure === true;
}

function definirSection(doc, numero) {
  const e = etatStructure(doc);
  if (e.section !== numero) {
    e.section = numero;
    e.titres = [0, 0, 0];
  }
}

function repererDoc(doc, entree) {
  const e = etats.get(doc);
  if (e && e.reperes) e.reperes.ajouter(doc, entree);
}

function prefixeTitre(doc, niveau) {
  const e = etats.get(doc);
  if (!e || !e.reglages.titres_numerotes) return null;
  const rang = niveau - 1;
  e.titres[rang] += 1;
  for (let k = rang + 1; k < 3; k++) e.titres[k] = 0;
  const parts = [];
  for (let k = 0; k < rang; k++) {
    if (!e.titres[k]) e.titres[k] = 1;
    parts.push(e.titres[k]);
  }
  parts.push(e.titres[rang]);
  return parts.join('.');
}

function notesDe(spans) {
  return (spans || []).filter((s) => s && typeof s.note === 'string' && s.note.length > 0);
}

function policesNote(e) {
  const p = e.polices || {};
  return { normal: p.normal || F, gras: p.gras || FB };
}

function hauteurNote(doc, e, texte) {
  const g = geoDe(doc);
  doc.font(policesNote(e).normal).fontSize(TAILLE_NOTE);
  return doc.heightOfString(`${PLACEHOLDER_APPEL}  ${texte}`, { width: g.CW }) + 2;
}

function ajusterMarges(doc) {
  const g = geoDe(doc);
  doc.page.margins.bottom = g.PH - g.BOTTOM + (doc.heimdallReserveBas || 0);
}

function attendreNotes(doc, spans, style) {
  const notes = notesDe(spans);
  if (!notes.length) return;
  const e = etatStructure(doc);
  e.polices = style.polices;
  activerReserve(doc, e);
  for (const s of notes) {
    if (e.attente.has(s)) continue;
    const h = hauteurNote(doc, e, propre(s.note, style));
    e.attente.set(s, h);
    e.enAttente += h;
  }
  ajusterMarges(doc);
}

function viderAttente(doc) {
  const e = etats.get(doc);
  if (!e || !e.attente.size) return;
  e.attente.clear();
  e.enAttente = 0;
  ajusterMarges(doc);
}

function numeroNote(doc, span) {
  const e = etatStructure(doc);
  let n = e.numeros.get(span);
  if (!n) {
    e.compteur += 1;
    n = e.compteur;
    e.numeros.set(span, n);
  }
  return n;
}

function enregistrerNote(doc, span, numero, style) {
  const e = etatStructure(doc);
  e.polices = style.polices;
  activerReserve(doc, e);
  const texte = propre(span.note, style);
  const h = hauteurNote(doc, e, texte);
  const attendue = e.attente.get(span);
  if (attendue !== undefined) {
    e.enAttente = Math.max(0, e.enAttente - attendue);
    e.attente.delete(span);
  }
  const plafond = plafondNotes(doc);
  let cible = indexPage(doc);
  for (;;) {
    let entree = e.notes.get(cible);
    if (!entree) {
      entree = { liste: [], hauteur: 0, vus: new Set(), cles: new Set() };
      e.notes.set(cible, entree);
    }
    if (entree.vus.has(span)) break;
    const cle = typeof span.appel === 'string' && span.appel ? `${span.appel}\u0000${span.note}` : null;
    if (cle !== null && entree.cles.has(cle)) break;
    if (entree.liste.length === 0 || FILET_NOTE + entree.hauteur + h <= plafond) {
      entree.liste.push({ numero, texte, h });
      entree.hauteur += h;
      entree.vus.add(span);
      if (cle !== null) entree.cles.add(cle);
      break;
    }
    cible += 1;
  }
  ajusterMarges(doc);
}

function dessinerNotes(doc) {
  const e = etats.get(doc);
  if (!e || e.notes.size === 0) return;
  const g = geoDe(doc);
  const dernier = Math.max(...e.notes.keys());
  while (indexPage(doc) < dernier) doc.addPage();
  const derniere = indexPage(doc);
  for (const [index, entree] of [...e.notes.entries()].sort((a, b) => a[0] - b[0])) {
    doc.switchToPage(index);
    let y = g.BOTTOM - FILET_NOTE - entree.hauteur;
    doc.save().moveTo(g.ML, y + 2).lineTo(g.ML + LARGEUR_FILET_NOTE, y + 2).lineWidth(0.5).strokeColor(HAIR).stroke().restore();
    y += FILET_NOTE;
    for (const note of entree.liste) {
      doc.save();
      const polices = policesNote(e);
      if (note.numero === null) {
        doc.font(polices.normal).fontSize(TAILLE_NOTE).fillColor(SUB).text(note.texte, g.ML, y, { width: g.CW });
      } else {
        doc.font(polices.gras).fontSize(TAILLE_NOTE).fillColor(SUB).text(String(note.numero), g.ML, y, { width: g.CW, continued: true, lineBreak: true });
        doc.font(polices.normal).fontSize(TAILLE_NOTE).fillColor(SUB).text(`  ${note.texte}`, { width: g.CW });
      }
      doc.restore();
      y += note.h;
    }
  }
  doc.switchToPage(derniere);
}

const STYLE_BLOCS = {
  polices: { normal: F, gras: FB, italique: FI, grasItalique: FBI, code: FM, codeGras: FMB },
  taille: 9.5,
  tailleCode: 8,
  tailleTitres: { 1: 13, 2: 11.5, 3: 10 },
  interligne: 1.5,
  couleurs: { texte: INK, secondaire: SUB, filet: HAIR, fond: PANEL, citation: FAINT, lien: '#2B5FA8', case: SUB },
  retrait: 14,
  retraitCitation: 12,
  filetCitation: 2,
  caseTaille: 7,
  espaceBloc: 5,
  espaceTitre: 4,
  margeTitre: 40,
  margeCode: 8,
  margeCellule: 4,
  iaItalique: false,
  x: MX,
  largeur: CW,
};

const HORS_WINANSI = /[^\u0009\u000A -~ -ÿ€‚ƒ„…†‡ˆ‰Š‹ŒŽ‘’“”•–—˜™š›œžŸ]/g;
const LIEN_HTTP = /^https?:\/\/[^/\\\s]\S*$/i;

const TEXTE_CLAIR = '#16181D';
const TEXTE_SOMBRE = '#FFFFFF';
const FACTEUR_MARQUE = 0.65;
const RELEVE_EXPOSANT = 0.35;
const ABAISSE_INDICE = 0.15;
const ALIGNEMENT_PDF = { centre: 'center', droite: 'right', justifie: 'justify' };

const PALETTE_DEFAUT = Object.freeze([
  '#FFF3A3', '#FFD9A8', '#FFC2C2', '#F8C8E8', '#E3CCF7', '#C9D6FF',
  '#BFE6FF', '#B8F0E4', '#C8F2C0', '#E3EEA6', '#E6E0D4', '#D6DAE0',
].map((couleur) => Object.freeze({ couleur, texte: TEXTE_CLAIR })));

const RE_HEX = /^#[0-9a-fA-F]{6}$/;

function texteSur(couleur) {
  if (!RE_HEX.test(couleur)) return TEXTE_CLAIR;
  const v = [1, 3, 5].map((i) => parseInt(couleur.slice(i, i + 2), 16) / 255)
    .map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
  const luminance = 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2];
  return luminance > 0.4 ? TEXTE_CLAIR : TEXTE_SOMBRE;
}

function couleurSurlignage(s, style) {
  if (!s || !Number.isInteger(s.highlight) || s.highlight < 0 || s.highlight > 11) return null;
  const palette = Array.isArray(style.palette) ? style.palette : PALETTE_DEFAUT;
  const entree = palette[s.highlight] || PALETTE_DEFAUT[s.highlight];
  if (!entree || !RE_HEX.test(entree.couleur)) return null;
  return { couleur: entree.couleur, texte: RE_HEX.test(entree.texte) ? entree.texte : texteSur(entree.couleur) };
}

function installerSurlignage(doc, etat) {
  const original = doc._fragment;
  doc._fragment = function fragmentSurligne(text, x, y, options) {
    const h = etat.courant;
    const brut = `${text}`.replace(/\n/g, '');
    if (h && brut.length > 0) {
      const alignement = options.align || 'left';
      const espacement = options.characterSpacing || 0;
      let ecart = options.wordSpacing || 0;
      let debut = x;
      if (options.width) {
        if (alignement === 'right') {
          debut += options.lineWidth - this.widthOfString(brut.replace(/\s+$/, ''), options);
        } else if (alignement === 'center') {
          debut += options.lineWidth / 2 - options.textWidth / 2;
        } else if (alignement === 'justify') {
          const mots = brut.trim().split(/\s+/);
          const largeurMots = this.widthOfString(brut.replace(/\s+/g, ''), options);
          const espace = this.widthOfString(' ') + espacement;
          ecart = Math.max(0, (options.lineWidth - largeurMots) / Math.max(1, mots.length - 1) - espace);
        }
      }
      const largeur = options.textWidth + ecart * (options.wordCount - 1) + espacement * (brut.length - 1);
      if (Number.isFinite(largeur) && largeur > 0) {
        this.save().fillColor(h.couleur).rect(debut, y, largeur, this.currentLineHeight()).fill().restore();
        this.fillColor(h.texte);
      }
    }
    return original.call(this, text, x, y, options);
  };
  return () => { delete doc._fragment; };
}

const propre = (t, style) => {
  if (style && style.unicode) return nettoyerTexteUnicode(t);
  return String(t == null ? '' : t).replace(/\t/g, '  ').replace(HORS_WINANSI, '?');
};

function ecartLigne(doc, style, taille) {
  if (!style.interligneFacteur) return style.interligne;
  return Math.max(0, taille * style.interligneFacteur - doc.currentLineHeight());
}

function policeSpan(s, style, ctx) {
  const p = style.polices;
  if (s.code) return s.bold ? p.codeGras : p.code;
  const italique = s.italic || (style.iaItalique && s.ia !== undefined) || ctx.italique;
  if (ctx.titre && p.titres) {
    if (s.bold || ctx.gras) return italique ? p.titresGrasItalique : p.titresGras;
    return italique ? p.titresItalique : p.titres;
  }
  if (s.bold || ctx.gras) return italique ? p.grasItalique : p.gras;
  return italique ? p.italique : p.normal;
}

function appelsDeNotes(doc, spans) {
  if (!notesDe(spans).length) return spans;
  return spans.map((s) => {
    if (!s || typeof s.note !== 'string' || !s.note) return s;
    if (typeof s.appel === 'string' && s.appel) return { text: s.appel, appelDe: s, sansNumero: true };
    return { text: String(numeroNote(doc, s)), superscript: true, appelDe: s };
  });
}

function lienPermis(href, style) {
  if (!style.confiance) return false;
  return estDeConfiance('url', href, style.confiance);
}

function marqueSuggestion(s, style) {
  if (!s || (s.suggestion !== 'ajout' && s.suggestion !== 'retrait')) return null;
  if (style.diffusion === 'finale') throw new Error('suggestion_en_finale');
  return s.suggestion;
}

function ecrireSpans(doc, spans, x, y, largeur, style, ctx = {}) {
  const liste = (appelsDeNotes(doc, spans) || []).filter((s) => s && s.text !== undefined && propre(s.text, style) !== '');
  if (!liste.length) return false;
  const taille = ctx.taille || style.taille;
  const align = ALIGNEMENT_PDF[ctx.alignement];
  const decale = liste.some((s) => s.superscript || s.subscript);
  const surlignes = liste.some((s) => couleurSurlignage(s, style));
  const etatSurlignage = { courant: null };
  const retirer = surlignes ? installerSurlignage(doc, etatSurlignage) : null;
  try {
    liste.forEach((s, i) => {
      const lien = typeof s.link === 'string' && LIEN_HTTP.test(s.link) && lienPermis(s.link, style) ? s.link : null;
      const tailleBase = s.code ? Math.min(taille, style.tailleCode + 1) : taille;
      const surligne = couleurSurlignage(s, style);
      const marque = s.superscript ? 1 : s.subscript ? -1 : 0;
      const police = policeSpan(s, style, ctx);
      doc.font(police).fontSize(tailleBase);
      const montee = decale ? doc._font.ascender * tailleBase / 1000 : 0;
      const tailleSpan = marque ? tailleBase * FACTEUR_MARQUE : tailleBase;
      const suggestion = marqueSuggestion(s, style);
      const couleurBase = suggestion === 'retrait' ? style.couleurs.secondaire : (ctx.couleur || style.couleurs.texte);
      const couleurTexte = lien ? style.couleurs.lien : (surligne ? surligne.texte : couleurBase);
      doc.font(police).fontSize(tailleSpan).fillColor(couleurTexte);
      const opts = {
        width: largeur,
        lineGap: ecartLigne(doc, style, tailleSpan),
        continued: i < liste.length - 1,
        underline: !!(s.underline || lien || suggestion === 'ajout'),
        strike: !!(s.strike || suggestion === 'retrait'),
      };
      if (lien) opts.link = lien;
      if (align) opts.align = align;
      if (decale) {
        opts.baseline = marque === 0 ? 'top' : (marque > 0 ? tailleBase * RELEVE_EXPOSANT : -tailleBase * ABAISSE_INDICE) - montee;
      }
      etatSurlignage.courant = surligne ? { couleur: surligne.couleur, texte: couleurTexte } : null;
      if (i === 0) doc.text(propre(s.text, style), x, y, opts);
      else doc.text(propre(s.text, style), opts);
      etatSurlignage.courant = null;
      if (s.appelDe) enregistrerNote(doc, s.appelDe, s.sansNumero ? null : Number(s.text), style);
    });
  } finally {
    if (retirer) retirer();
  }
  return true;
}

function texteBrut(spans, style) {
  return (spans || []).map((s) => (s && typeof s.note === 'string' && s.note ? (typeof s.appel === 'string' && s.appel ? s.appel : PLACEHOLDER_APPEL) : propre(s && s.text, style))).join('');
}

function hauteurSpans(doc, spans, largeur, style, ctx = {}) {
  const t = texteBrut(spans, style);
  if (!t) return 0;
  const gras = ctx.gras || (spans || []).some((s) => s && s.bold);
  const taille = ctx.taille || style.taille;
  doc.font(gras ? style.polices.gras : style.polices.normal).fontSize(taille);
  return doc.heightOfString(t, { width: largeur, lineGap: ecartLigne(doc, style, taille) });
}

function hauteurLigne(doc, style, taille) {
  const t = taille || style.taille;
  doc.font(style.polices.normal).fontSize(t);
  return doc.currentLineHeight() + ecartLigne(doc, style, t);
}

const NATURES_PDF = { constat: 'Constat', interpretation: 'Interprétation', hypothese: 'Hypothèse' };
const CONFIANCES_PDF = { faible: 'faible', moyenne: 'moyenne', elevee: 'élevée' };
const TAILLE_REPERE = 7.5;
const ESPACE_REPERE = 2;

const LEGENDE_NATURE = "Constat : fait observé dans une source du dossier. Interprétation : sens donné à un ou plusieurs constats. Hypothèse : explication possible, non démontrée. La confiance (faible, moyenne, élevée) est celle de l'analyste.";

const valeurDe = (table, cle) => (typeof cle === 'string' && Object.prototype.hasOwnProperty.call(table, cle) ? table[cle] : null);

function natureDe(bloc) {
  return bloc && bloc.type === 'paragraph' ? valeurDe(NATURES_PDF, bloc.nature) && bloc.nature : null;
}

function aNature(blocs) {
  return (blocs || []).some((b) => {
    if (!b) return false;
    switch (b.type) {
      case 'paragraph': return Boolean(natureDe(b));
      case 'bulletList':
      case 'orderedList': return (b.items || []).some(aNature);
      case 'taskList': return (b.items || []).some((it) => aNature(it.blocs));
      case 'blockquote':
      case 'callout': return aNature(b.blocs);
      default: return false;
    }
  });
}

function repere(doc, nature, confiance, c, style) {
  const libelle = propre(NATURES_PDF[nature], style);
  const suite = nature !== 'constat' ? valeurDe(CONFIANCES_PDF, confiance) : null;
  doc.font(style.polices.gras).fontSize(TAILLE_REPERE).fillColor(style.couleurs.texte);
  doc.text(libelle, c.x, doc.y, { width: c.largeur, continued: Boolean(suite), lineBreak: !suite });
  if (suite) {
    doc.font(style.polices.normal).fillColor(style.couleurs.secondaire)
      .text(propre(` · confiance ${suite}`, style), { width: c.largeur, lineBreak: false });
  }
  doc.y += ESPACE_REPERE;
}

function paragraphe(doc, bloc, c, style) {
  const spans = bloc.spans;
  if (!texteBrut(spans, style)) { doc.y += style.espaceBloc; return; }
  const nature = natureDe(bloc);
  attendreNotes(doc, spans, style);
  ensure(doc, hauteurLigne(doc, style) * 2 + (nature ? hauteurLigne(doc, style, TAILLE_REPERE) + ESPACE_REPERE : 0));
  if (nature) repere(doc, nature, bloc.confiance, c, style);
  const ctx = nature === 'hypothese' ? { italique: true } : {};
  if (bloc.alignement) ctx.alignement = bloc.alignement;
  ecrireSpans(doc, spans, c.x, doc.y, c.largeur, style, ctx);
  viderAttente(doc);
  doc.y += style.espaceBloc;
}

function titre(doc, bloc, c, style) {
  const taille = style.tailleTitres[bloc.level] || style.tailleTitres[3];
  ensure(doc, taille * 1.25 + style.margeTitre);
  doc.y += style.espaceTitre;
  const niveau = style.tailleTitres[bloc.level] ? bloc.level : 3;
  const ctx = { gras: true, taille };
  if (bloc.alignement) ctx.alignement = bloc.alignement;
  if (style.polices.titres) ctx.titre = true;
  if (style.grasTitres) ctx.gras = style.grasTitres[niveau] !== false;
  if (style.couleursTitres && style.couleursTitres[niveau]) ctx.couleur = style.couleursTitres[niveau];
  const prefixe = prefixeTitre(doc, niveau);
  const spans = prefixe ? [{ text: `${prefixe} ` }, ...(bloc.spans || [])] : bloc.spans;
  if (niveau <= 2) repererDoc(doc, { type: 'titre', niveau, numero: prefixe, texte: texteBrut(bloc.spans, style).trim(), y: doc.y });
  ecrireSpans(doc, spans, c.x, doc.y, c.largeur, style, ctx);
  doc.y += style.espaceBloc;
}

function tick(doc, x, y, style) {
  const t = style.caseTaille;
  doc.save().lineWidth(0.8).strokeColor(style.couleurs.case)
    .moveTo(x + 1.5, y + t * 0.55).lineTo(x + t * 0.42, y + t - 1.5).lineTo(x + t - 1.2, y + 1.5).stroke().restore();
}

function liste(doc, bloc, c, style, etat) {
  const items = bloc.items || [];
  items.forEach((item, i) => {
    const blocs = bloc.type === 'taskList' ? item.blocs : item;
    ensure(doc, hauteurLigne(doc, style) * 2);
    const y = doc.y;
    if (bloc.type === 'taskList') {
      const t = style.caseTaille;
      doc.save().lineWidth(0.8).strokeColor(style.couleurs.case).rect(c.x, y + 1.5, t, t).stroke().restore();
      if (item.checked) tick(doc, c.x, y + 1.5, style);
    } else {
      const marque = bloc.type === 'orderedList' ? `${i + 1}.` : '•';
      doc.font(style.polices.normal).fontSize(style.taille).fillColor(style.couleurs.texte)
        .text(marque, c.x, y, { width: style.retrait - 2, lineBreak: false });
      doc.y = y;
    }
    blocsDans(doc, blocs, { x: c.x + style.retrait, largeur: c.largeur - style.retrait }, style, etat);
  });
}

function citation(doc, bloc, c, style, etat) {
  ensure(doc, hauteurLigne(doc, style) * 2);
  const page0 = etat.pages;
  const y0 = doc.y;
  const dx = style.retraitCitation;
  blocsDans(doc, bloc.blocs, { x: c.x + dx, largeur: c.largeur - dx }, style, etat);
  const debut = etat.pages === page0 ? y0 : geoDe(doc).TOP;
  const fin = doc.y - style.espaceBloc;
  if (fin > debut) {
    doc.save().rect(c.x, debut, style.filetCitation, fin - debut).fillColor(style.couleurs.citation).fill().restore();
  }
}

const CALLOUT_COLOURS = { red: '#B3261E', orange: '#B45309', green: '#2E7D32' };
const CALLOUT_PADDING = 8;
const CALLOUT_SEGMENT_MIN = 6;

function callout(doc, bloc, c, style, etat) {
  const colour = bloc.tone === 'accent' ? (style.accent || '#6E56CF') : (CALLOUT_COLOURS[bloc.tone] || style.couleurs.secondaire);
  const title = bloc.title ? propre(bloc.title, style) : '';
  ensure(doc, hauteurLigne(doc, style) * (title ? 3 : 2) + CALLOUT_PADDING * 2);
  const first = indexPage(doc);
  const top = doc.y;
  const bottoms = new Map();
  const ownAddPage = Object.prototype.hasOwnProperty.call(doc, 'addPage');
  const addPage = doc.addPage;
  // The frame is drawn afterwards, so the height reached on each page left behind must be kept.
  doc.addPage = function track(...args) {
    bottoms.set(indexPage(this), this.y);
    return addPage.apply(this, args);
  };
  try {
    doc.y = top + CALLOUT_PADDING;
    const inner = { x: c.x + CALLOUT_PADDING, largeur: c.largeur - CALLOUT_PADDING * 2 };
    if (title) {
      doc.font(style.polices.gras).fontSize(style.taille).fillColor(colour).text(title, inner.x, doc.y, { width: inner.largeur });
      doc.y += style.espaceBloc;
    }
    blocsDans(doc, bloc.blocs, inner, style, etat);
  } finally {
    if (ownAddPage) doc.addPage = addPage;
    else delete doc.addPage;
    frame(doc, c, colour, style, { first, top, bottoms });
  }
  doc.y += CALLOUT_PADDING;
}

function frame(doc, c, colour, style, { first, top, bottoms }) {
  const g = geoDe(doc);
  const last = indexPage(doc);
  const end = Math.min(Math.max(doc.y - style.espaceBloc + CALLOUT_PADDING / 2, first === last ? top : g.TOP), g.BOTTOM);
  const y = doc.y;
  for (let page = first; page <= last; page += 1) {
    const from = page === first ? top : g.TOP - CALLOUT_PADDING / 2;
    const to = page === last ? end : Math.min(bottoms.get(page) ?? g.BOTTOM, g.BOTTOM);
    if (to - from < CALLOUT_SEGMENT_MIN) continue;
    if (page !== indexPage(doc)) doc.switchToPage(page);
    doc.save().lineWidth(0.8).strokeColor(colour).rect(c.x, from, c.largeur, to - from).stroke().restore();
  }
  if (indexPage(doc) !== last) doc.switchToPage(last);
  doc.y = y;
}

function code(doc, bloc, c, style) {
  const lignes = String(bloc.text == null ? '' : bloc.text).split(/\r?\n/);
  const m = style.margeCode;
  const l = c.largeur - m * 2;
  doc.font(style.polices.code).fontSize(style.tailleCode);
  const lh = doc.currentLineHeight();
  ensure(doc, lh * 2 + m);
  doc.save().rect(c.x, doc.y, c.largeur, m / 2).fillColor(style.couleurs.fond).fill().restore();
  doc.y += m / 2;
  for (const brute of lignes) {
    const ligne = propre(brute, style) || ' ';
    doc.font(style.polices.code).fontSize(style.tailleCode);
    const h = Math.max(lh, doc.heightOfString(ligne, { width: l }));
    ensure(doc, h);
    const y = doc.y;
    doc.save().rect(c.x, y, c.largeur, h).fillColor(style.couleurs.fond).fill().restore();
    doc.font(style.polices.code).fontSize(style.tailleCode).fillColor(style.couleurs.texte)
      .text(ligne, c.x + m, y, { width: l });
    doc.y = y + h;
  }
  doc.save().rect(c.x, doc.y, c.largeur, m / 2).fillColor(style.couleurs.fond).fill().restore();
  doc.y += m / 2 + style.espaceBloc;
}

const TAILLE_SOURCE = 9;

function utcLisible(iso) {
  if (typeof iso !== 'string') return null;
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? null : `${d.toISOString().slice(0, 19).replace('T', ' ')} UTC`;
}

function lignesSource(b) {
  const f = b.fige && typeof b.fige === 'object' ? b.fige : {};
  const date = (iso) => utcLisible(iso) || 'date inconnue';
  const lignes = [];
  switch (b.type) {
    case 'ioc':
      lignes.push({ t: `Indicateur · ${f.type}`, g: true }, { t: f.valeur, code: true });
      if (typeof f.malveillant === 'boolean') lignes.push({ t: f.malveillant ? 'Marqué malveillant' : 'Non marqué malveillant', s: true });
      break;
    case 'preuve':
      lignes.push({ t: 'Preuve', g: true }, { t: f.nom }, { t: `SHA-256 ${f.sha256}`, code: true }, { t: `versée au dossier le ${date(f.verseeLe)}`, s: true });
      if (Number.isInteger(f.piece)) lignes.push({ t: `pièce ${f.piece}`, s: true });
      break;
    case 'evenement':
      lignes.push({ t: 'Événement', g: true }, { t: utcLisible(f.horodatage) || 'sans horodatage' });
      if (f.hote) lignes.push({ t: `Hôte : ${f.hote}` });
      if (f.utilisateur) lignes.push({ t: `Utilisateur : ${f.utilisateur}` });
      if (f.description) lignes.push({ t: f.description });
      break;
    case 'technique':
      lignes.push({ t: 'Technique ATT&CK', g: true }, { t: `${f.techniqueId} ${f.nom}` }, { t: `Tactique : ${f.tactique}` }, { t: 'confirmée par un analyste', s: true });
      break;
    case 'carnet':
      lignes.push({ t: 'Carnet', g: true }, { t: f.titre, g: true }, { t: f.texte }, { t: `copié du carnet le ${date(f.date)} par ${f.auteur || 'auteur inconnu'}`, s: true });
      break;
    default:
      return [];
  }
  lignes.push({ t: `valeur figée le ${date(b.figeLe)}`, s: true });
  return lignes;
}

function blocSource(doc, bloc, c, style) {
  const b = bloc && bloc.bloc && typeof bloc.bloc === 'object' ? bloc.bloc : null;
  if (!b) return;
  const lignes = lignesSource(b);
  if (!lignes.length) return;
  const m = style.margeCode;
  const l = c.largeur - m * 2;
  const mesure = (ln) => {
    doc.font(ln.code ? style.polices.code : ln.g ? style.polices.gras : style.polices.normal).fontSize(ln.code ? style.tailleCode : TAILLE_SOURCE);
    return Math.max(doc.currentLineHeight(), doc.heightOfString(propre(ln.t, style) || ' ', { width: l }));
  };
  ensure(doc, mesure(lignes[0]) * 2 + m);
  doc.save().rect(c.x, doc.y, c.largeur, m / 2).fillColor(style.couleurs.fond).fill().restore();
  doc.y += m / 2;
  for (const ln of lignes) {
    const h = mesure(ln);
    ensure(doc, h);
    const y = doc.y;
    doc.save().rect(c.x, y, c.largeur, h).fillColor(style.couleurs.fond).fill().restore();
    doc.font(ln.code ? style.polices.code : ln.g ? style.polices.gras : style.polices.normal)
      .fontSize(ln.code ? style.tailleCode : TAILLE_SOURCE)
      .fillColor(ln.s ? style.couleurs.secondaire : style.couleurs.texte)
      .text(propre(ln.t, style) || ' ', c.x + m, y, { width: l });
    doc.y = y + h;
  }
  doc.save().rect(c.x, doc.y, c.largeur, m / 2).fillColor(style.couleurs.fond).fill().restore();
  doc.y += m / 2 + style.espaceBloc;
}

const TITRES_ANALYSE = {
  matrice_risque: 'Matrice des risques',
  attack: 'Techniques ATT&CK',
  chronologie: 'Chronologie des événements signalés',
  graphique: 'Niveaux de détection et gravité des IOC',
};
const ORIGINES_ANALYSE = { etiquette: 'étiquette', sigma: 'Sigma', hayabusa: 'Hayabusa' };
const TAILLE_ANALYSE = 9;
const LARGEUR_LIBELLE_BARRE = 84;
const LARGEUR_VALEUR_BARRE = 44;

function ligneAnalyse(doc, texte, c, style, { gras = false, secondaire = false } = {}) {
  ensure(doc, hauteurLigne(doc, style) * 2);
  ecrireSpans(doc, [{ text: texte, bold: gras }], c.x, doc.y, c.largeur, style, secondaire ? { couleur: style.couleurs.secondaire } : {});
  doc.y += 2;
}

function tableAnalyse(doc, entetes, lignes, largeurs, c, style, etat) {
  const cellule = (t) => [{ text: t === null || t === undefined ? '' : String(t) }];
  const rows = [{ header: true, cells: entetes.map(cellule) }, ...lignes.map((l) => ({ header: false, cells: l.map(cellule) }))];
  tableau(doc, { type: 'table', rows, largeurs }, c, style, etat);
}

function barresAnalyse(doc, titre, precision, lignes, c, style) {
  const h = hauteurLigne(doc, style, TAILLE_ANALYSE);
  ensure(doc, h * 4);
  ligneAnalyse(doc, titre, c, style, { gras: true });
  if (precision) ligneAnalyse(doc, precision, c, style, { secondaire: true });
  const max = Math.max(1, ...lignes.map((l) => l.nombre));
  const zone = Math.max(10, c.largeur - LARGEUR_LIBELLE_BARRE - LARGEUR_VALEUR_BARRE - 8);
  for (const l of lignes) {
    ensure(doc, h + 2);
    const y = doc.y;
    doc.font(style.polices.normal).fontSize(TAILLE_ANALYSE).fillColor(style.couleurs.texte)
      .text(propre(l.libelle, style), c.x, y, { width: LARGEUR_LIBELLE_BARRE, lineBreak: false });
    const longueur = l.nombre > 0 ? Math.max(1, (zone * l.nombre) / max) : 0;
    const x = c.x + LARGEUR_LIBELLE_BARRE + 4;
    if (longueur > 0) doc.save().rect(x, y + 1, longueur, Math.max(2, h - 3)).fillColor(style.couleurs.texte).fill().restore();
    doc.font(style.polices.normal).fontSize(TAILLE_ANALYSE).fillColor(style.couleurs.secondaire)
      .text(String(l.nombre), x + longueur + 4, y, { width: LARGEUR_VALEUR_BARRE, lineBreak: false });
    doc.y = y + h + 1;
  }
  doc.y += style.espaceBloc;
}

function corpsMatrice(doc, k, c, style, etat) {
  tableAnalyse(
    doc,
    ['Constat', 'Gravité', 'Impact', 'Score', 'Niveau'],
    k.constats.map((x) => [x.libelle, x.gravite, x.impact, x.score, x.bande]),
    [300, 72, 68, 60, 84],
    c, style, etat,
  );
  ligneAnalyse(doc, k.formule, c, style, { secondaire: true });
  ligneAnalyse(doc, k.mention, c, style, { secondaire: true });
  ligneAnalyse(doc, `établie par ${k.auteur || 'auteur inconnu'}`, c, style, { secondaire: true });
}

function corpsAttack(doc, k, c, style, etat) {
  ligneAnalyse(doc, 'Techniques confirmées par un analyste', c, style, { gras: true });
  if (k.confirmees.length === 0) ligneAnalyse(doc, 'Aucune technique confirmée par un analyste.', c, style, { secondaire: true });
  else tableAnalyse(doc, ['Technique', 'Nom', 'Tactique', 'Événements liés'], k.confirmees.map((x) => [x.techniqueId, x.nom, x.tactique, x.evenements]), [84, 220, 130, 100], c, style, etat);
  ligneAnalyse(doc, 'Détections, non confirmées', c, style, { gras: true });
  ligneAnalyse(doc, "Étiquettes automatiques par type d'artefact et règles Sigma ou Hayabusa : à confirmer par un analyste.", c, style, { secondaire: true });
  if (k.detections.length === 0) ligneAnalyse(doc, 'Aucune détection enregistrée.', c, style, { secondaire: true });
  else tableAnalyse(doc, ['Origine', 'Technique', 'Source', 'Nombre'], k.detections.map((x) => [ORIGINES_ANALYSE[x.origine] || x.origine, x.techniqueId, x.source || '', x.nombre]), [90, 90, 200, 76], c, style, etat);
  if (k.tronque) ligneAnalyse(doc, 'liste tronquée', c, style, { secondaire: true });
}

function corpsChronologie(doc, k, c, style, etat) {
  if (k.lignes.length === 0) {
    ligneAnalyse(doc, "Aucun événement signalé par l'analyste.", c, style, { secondaire: true });
    return;
  }
  tableAnalyse(
    doc,
    ['Horodatage (UTC)', 'Hôte', 'Utilisateur', 'Description', 'Source'],
    k.lignes.map((l) => [l.horodatage ? (utcLisible(l.horodatage) || 'sans horodatage') : 'sans horodatage', l.hote, l.utilisateur, l.description, l.source]),
    [130, 90, 96, 250, 80],
    c, style, etat,
  );
  const n = k.affichees;
  if (k.total > n) ligneAnalyse(doc, `${n} événement${n > 1 ? 's' : ''} affiché${n > 1 ? 's' : ''} sur ${k.total}`, c, style, { secondaire: true });
  else ligneAnalyse(doc, `${k.total} événement${k.total > 1 ? 's' : ''} signalé${k.total > 1 ? 's' : ''} par l'analyste`, c, style, { secondaire: true });
}

function corpsGraphique(doc, k, c, style) {
  barresAnalyse(doc, 'Niveaux Sigma', 'règles ayant au moins une correspondance, par niveau', k.niveaux.sigma.map((l) => ({ libelle: l.niveau, nombre: l.nombre })), c, style);
  barresAnalyse(doc, 'Niveaux Hayabusa', 'détections par niveau', k.niveaux.hayabusa.map((l) => ({ libelle: l.niveau, nombre: l.nombre })), c, style);
  barresAnalyse(doc, 'Gravité des IOC (0 à 10)', 'nombre d’indicateurs par gravité attribuée', k.ioc.histogramme.map((l) => ({ libelle: String(l.gravite), nombre: l.nombre })), c, style);
  ligneAnalyse(doc, 'échelles distinctes, non additionnées', c, style, { secondaire: true });
}

function blocAnalyse(doc, bloc, c, style, etat) {
  const a = bloc && bloc.analyse && typeof bloc.analyse === 'object' ? bloc.analyse : null;
  if (!a || !contenuStructureValide(a.type, a.contenu)) throw new Error("Analyse figée absente ou invalide à l'export");
  ensure(doc, hauteurLigne(doc, style) * 4);
  ligneAnalyse(doc, TITRES_ANALYSE[a.type], c, style, { gras: true });
  if (a.type === 'matrice_risque') corpsMatrice(doc, a.contenu, c, style, etat);
  else if (a.type === 'attack') corpsAttack(doc, a.contenu, c, style, etat);
  else if (a.type === 'chronologie') corpsChronologie(doc, a.contenu, c, style, etat);
  else corpsGraphique(doc, a.contenu, c, style);
  ligneAnalyse(doc, `relevé le ${utcLisible(a.releveLe) || 'date inconnue'}`, c, style, { secondaire: true });
  doc.y += style.espaceBloc;
}

const PX_VERS_PT = 0.75;
const COLONNES_TABLEAU_MAX = 20;
const ESPACE_LEGENDE = 3;

function fondCellule(indice, style) {
  if (!Number.isInteger(indice)) return null;
  return couleurSurlignage({ highlight: indice }, style);
}

function largeursColonnes(rows, n, total, largeurs) {
  const connus = [];
  for (let i = 0; i < n; i++) {
    const px = Array.isArray(largeurs) ? largeurs[i] : 0;
    connus.push(Number.isFinite(px) && px > 0 ? px * PX_VERS_PT : 0);
  }
  const positifs = connus.filter((x) => x > 0);
  if (!positifs.length) return Array.from({ length: n }, () => total / n);
  const moyenne = positifs.reduce((a, x) => a + x, 0) / positifs.length;
  const brutes = connus.map((x) => (x > 0 ? x : moyenne));
  const somme = brutes.reduce((a, x) => a + x, 0);
  const echelle = somme > total ? total / somme : 1;
  return brutes.map((x) => x * echelle);
}

function porteeDe(row, i, n) {
  const p = Array.isArray(row.portees) ? row.portees[i] : 1;
  return Number.isInteger(p) && p > 1 ? Math.min(p, n) : 1;
}

function legendeTableau(doc, bloc, c, style, etat) {
  const budget = etat && etat.budget;
  const numero = budget ? (budget.tableaux = (budget.tableaux || 0) + 1) : 1;
  const texte = propre(bloc.legende, style);
  if (!texte) return;
  ensure(doc, hauteurLigne(doc, style) * 3);
  repererDoc(doc, { type: 'tableau', numero, texte: texte.trim(), y: doc.y });
  ecrireSpans(doc, [{ text: `Tableau ${numero} : `, bold: true }, { text: texte }], c.x, doc.y, c.largeur, style, { couleur: style.couleurs.secondaire });
  doc.y += ESPACE_LEGENDE;
}

function tableau(doc, bloc, c, style, etat) {
  const rows = bloc.rows || [];
  const n = Math.min(COLONNES_TABLEAU_MAX, rows.reduce((mx, r) => {
    const cells = r.cells || [];
    let somme = 0;
    for (let i = 0; i < cells.length; i++) somme += porteeDe(r, i, COLONNES_TABLEAU_MAX);
    return Math.max(mx, somme);
  }, 0));
  if (!n) {
    if (bloc.tronque) tronque(doc, c, style);
    return;
  }
  if (typeof bloc.legende === 'string' && bloc.legende) legendeTableau(doc, bloc, c, style, etat);
  const p = style.margeCellule;
  const largeurs = largeursColonnes(rows, n, c.largeur, bloc.largeurs);
  const decalages = [0];
  largeurs.forEach((w, i) => decalages.push(decalages[i] + w));
  const totale = decalages[n];

  const geometrie = (row) => {
    const cells = row.cells || [];
    const places = [];
    let col = 0;
    for (let i = 0; i < cells.length && col < n; i++) {
      const portee = Math.min(porteeDe(row, i, n), n - col);
      places.push({ i, x: decalages[col], w: decalages[col + portee] - decalages[col] });
      col += portee;
    }
    return places;
  };

  const dessiner = (row) => {
    const ctx = row.header ? { gras: true } : {};
    const places = geometrie(row);
    let h = 0;
    for (const place of places) {
      h = Math.max(h, hauteurSpans(doc, row.cells[place.i], place.w - p * 2, style, ctx));
    }
    h = Math.max(h, hauteurLigne(doc, style)) + p * 2;
    return { row, ctx, places, h };
  };

  const peindre = ({ row, ctx, places, h }) => {
    const y = doc.y;
    if (row.header) doc.save().rect(c.x, y, totale, h).fillColor(style.couleurs.fond).fill().restore();
    const fonds = Array.isArray(row.fonds) ? row.fonds : [];
    for (const place of places) {
      const fond = fondCellule(fonds[place.i], style);
      if (fond) doc.save().fillColor(fond.couleur).rect(c.x + place.x, y, place.w, h).fill().restore();
      const cellCtx = fond ? { ...ctx, couleur: fond.texte } : ctx;
      ecrireSpans(doc, row.cells[place.i], c.x + place.x + p, y + p, place.w - p * 2, style, cellCtx);
    }
    doc.save().moveTo(c.x, y + h).lineTo(c.x + totale, y + h).lineWidth(0.5).strokeColor(style.couleurs.filet).stroke().restore();
    doc.y = y + h;
  };

  let enTetes = 0;
  while (enTetes < rows.length && rows[enTetes].header) enTetes++;
  const mesures = rows.map(dessiner);
  const g = geoDe(doc);
  const hauteurEntetes = mesures.slice(0, enTetes).reduce((a, m) => a + m.h, 0);
  const repeter = enTetes > 0 && enTetes < rows.length && hauteurEntetes <= (g.BOTTOM - g.TOP) / 2;

  const spansDeLigne = (m) => m.places.flatMap((place) => m.row.cells[place.i] || []);
  mesures.forEach((m, index) => {
    const avant = etat ? etat.pages : 0;
    attendreNotes(doc, spansDeLigne(m), style);
    ensure(doc, m.h);
    if (repeter && index >= enTetes && etat && etat.pages !== avant) {
      for (let k = 0; k < enTetes; k++) {
        attendreNotes(doc, spansDeLigne(mesures[k]), style);
        peindre(mesures[k]);
      }
      ensure(doc, m.h);
    }
    peindre(m);
    viderAttente(doc);
  });
  doc.y += style.espaceBloc;
  if (bloc.tronque) tronque(doc, c, style);
}

function empreinteDe(octets) {
  let e = empreintesOctets.get(octets);
  if (!e) {
    e = crypto.createHash('sha256').update(octets).digest('hex');
    empreintesOctets.set(octets, e);
  }
  return e;
}

function validationImage(octets) {
  let v = validations.get(octets);
  if (!v) {
    v = validerImage(octets, LIMITES_CAPTURE);
    validations.set(octets, v);
  }
  return v;
}

function imagePretePourPdf(doc, bloc) {
  if (!Buffer.isBuffer(bloc.octets) || bloc.octets.length === 0) return null;
  if (empreinteDe(bloc.octets) !== bloc.sha256) return null;
  let cache = images.get(doc);
  if (!cache) {
    cache = new Map();
    images.set(doc, cache);
  }
  if (cache.has(bloc.sha256)) return cache.get(bloc.sha256);
  const mesure = etats.has(doc) && etats.get(doc).mesure;
  let prete = null;
  try {
    const validation = validationImage(bloc.octets);
    if (validation.ok) prete = { image: mesure ? null : doc.openImage(bloc.octets), largeur: validation.largeur, hauteur: validation.hauteur };
  } catch {
    prete = null;
  }
  cache.set(bloc.sha256, prete);
  return prete;
}

function empreinteCourte(bloc) {
  return typeof bloc.sha256 === 'string' && RE_SHA256.test(bloc.sha256) ? bloc.sha256.slice(0, 16) : '';
}

function cadreImage(doc, bloc, c, style, message) {
  const court = empreinteCourte(bloc);
  ensure(doc, HAUTEUR_CADRE_IMAGE + style.espaceBloc);
  const y = doc.y;
  doc.save().lineWidth(0.75).strokeColor(style.couleurs.secondaire).dash(3, { space: 3 }).rect(c.x, y, c.largeur, HAUTEUR_CADRE_IMAGE).stroke().undash().restore();
  ecrireSpans(doc, [{ text: message, italic: true }], c.x + 8, y + 16, c.largeur - 16, style, { couleur: style.couleurs.secondaire });
  if (court) ecrireSpans(doc, [{ text: `SHA-256 ${court}`, code: true }], c.x + 8, y + 34, c.largeur - 16, style, { couleur: style.couleurs.secondaire, taille: TAILLE_MENTION_IMAGE });
  doc.y = y + HAUTEUR_CADRE_IMAGE + style.espaceBloc;
}

function imageBlocInterne(doc, bloc, c, style, etat) {
  const budget = (etat && etat.budget) || {};
  const legende = typeof bloc.legende === 'string' ? propre(bloc.legende, style) : '';
  if (legende) budget.figures = (budget.figures || 0) + 1;
  const numero = budget.figures;
  if (bloc.etat === 'limite' || (budget.imagesDessinees || 0) >= IMAGES_DESSINEES_MAX) {
    cadreImage(doc, bloc, c, style, '[Image non dessinée : limite atteinte]');
    return;
  }
  const prete = imagePretePourPdf(doc, bloc);
  if (!prete) {
    cadreImage(doc, bloc, c, style, '[Image indisponible]');
    return;
  }
  budget.imagesDessinees = (budget.imagesDessinees || 0) + 1;
  const pct = Number.isInteger(bloc.largeur) && bloc.largeur >= 10 && bloc.largeur <= 100 ? bloc.largeur : 100;
  const g = geoDe(doc);
  const reserve = hauteurLigne(doc, style) * 2 + hauteurLigne(doc, style, TAILLE_MENTION_IMAGE) + style.espaceBloc * 2;
  const hauteurMax = Math.max(40, g.BOTTOM - g.TOP - reserve);
  let w = c.largeur * pct / 100;
  let h = w * prete.hauteur / prete.largeur;
  if (h > hauteurMax) {
    w = w * hauteurMax / h;
    h = hauteurMax;
  }
  ensure(doc, h + reserve);
  const y = doc.y;
  const x = bloc.alignement === 'gauche' ? c.x : bloc.alignement === 'droite' ? c.x + c.largeur - w : c.x + (c.largeur - w) / 2;
  if (prete.image) {
    doc.save();
    try {
      doc.image(prete.image, x, y, { width: w, height: h });
    } finally {
      doc.restore();
    }
  }
  doc.y = y + h + ESPACE_LEGENDE * 2;
  if (legende) {
    ensure(doc, hauteurLigne(doc, style) * 2);
    repererDoc(doc, { type: 'figure', numero, texte: legende.trim(), y: doc.y });
    ecrireSpans(doc, [{ text: `Figure ${numero} : `, bold: true }, { text: legende }], c.x, doc.y, c.largeur, style, { couleur: style.couleurs.secondaire });
    doc.y += ESPACE_LEGENDE;
  }
  ecrireSpans(doc, [{ text: `Illustration fournie par l'analyste, pas une pièce à conviction · SHA-256 ${empreinteCourte(bloc)}` }], c.x, doc.y, c.largeur, style, { couleur: style.couleurs.citation, taille: TAILLE_MENTION_IMAGE });
  doc.y += style.espaceBloc;
}

function libererImage(doc, bloc) {
  if (!Number.isInteger(bloc.usages) || bloc.usages < 1 || typeof bloc.sha256 !== 'string') return;
  let suivi = usages.get(doc);
  if (!suivi) {
    suivi = new Map();
    usages.set(doc, suivi);
  }
  let rec = suivi.get(bloc.sha256);
  if (!rec) {
    rec = { vus: 0, blocs: [] };
    suivi.set(bloc.sha256, rec);
  }
  rec.vus += 1;
  rec.blocs.push(bloc);
  if (rec.vus < bloc.usages) return;
  for (const b of rec.blocs) delete b.octets;
  suivi.delete(bloc.sha256);
  const cache = images.get(doc);
  if (cache) cache.delete(bloc.sha256);
}

function imageBloc(doc, bloc, c, style, etat) {
  const mesure = etats.has(doc) && etats.get(doc).mesure;
  try {
    imageBlocInterne(doc, bloc, c, style, etat);
  } finally {
    if (!mesure) libererImage(doc, bloc);
  }
}

function sautDePage(doc) {
  if (doc.y > geoDe(doc).TOP) doc.addPage();
}

function tronque(doc, c, style) {
  ensure(doc, hauteurLigne(doc, style) * 2);
  ecrireSpans(doc, [{ text: '[texte tronqué]', italic: true }], c.x, doc.y, c.largeur, style, { couleur: style.couleurs.secondaire });
  doc.y += style.espaceBloc;
}

function removedPassage(doc, c, style) {
  ensure(doc, hauteurLigne(doc, style) * 2);
  ecrireSpans(doc, [{ text: 'Passage non communiqué', italic: true }], c.x, doc.y, c.largeur, style, { couleur: style.couleurs.secondaire });
  doc.y += style.espaceBloc;
}

function blocsDans(doc, blocs, c, style, etat) {
  for (const bloc of blocs || []) {
    if (!bloc) continue;
    switch (bloc.type) {
      case 'paragraph': paragraphe(doc, bloc, c, style); break;
      case 'heading': titre(doc, bloc, c, style); break;
      case 'bulletList':
      case 'orderedList':
      case 'taskList': liste(doc, bloc, c, style, etat); break;
      case 'blockquote': citation(doc, bloc, c, style, etat); break;
      case 'callout': callout(doc, bloc, c, style, etat); break;
      case 'codeBlock': code(doc, bloc, c, style); break;
      case 'table': tableau(doc, bloc, c, style, etat); break;
      case 'tronque': tronque(doc, c, style); break;
      case 'pageBreak': sautDePage(doc); break;
      case 'removedPassage': removedPassage(doc, c, style); break;
      case 'image': imageBloc(doc, bloc, c, style, etat); break;
      case 'blocSource': blocSource(doc, bloc, c, style); break;
      case 'blocAnalyse': blocAnalyse(doc, bloc, c, style, etat); break;
      default: break;
    }
  }
}

class PlafondPages extends Error {}

function rendreBlocs(doc, blocs, style = STYLE_BLOCS) {
  const originales = { ...doc.page.margins };
  const touchees = new Set([doc.page]);
  const regler = () => {
    touchees.add(doc.page);
    const g = geoDe(doc);
    doc.page.margins.top = g.TOP;
    doc.page.margins.bottom = g.PH - g.BOTTOM + (doc.heimdallReserveBas || 0);
  };
  const budget = style.budget || { pages: 0, max: PAGES_MAX, marque: false };
  const pagesMax = style.pagesMax || budget.max;
  const etat = { pages: 0, budget };
  const frame = geoDe(doc);
  const c = { x: frame.ML, largeur: frame.CW };
  const marquer = () => {
    if (budget.marque) return;
    budget.marque = true;
    tronque(doc, c, style);
  };
  const surPage = () => {
    etat.pages += 1;
    budget.pages += 1;
    regler();
    doc.y = geoDe(doc).TOP;
    if (budget.pages >= pagesMax) throw new PlafondPages();
  };
  regler();
  doc.on('pageAdded', surPage);
  try {
    try {
      if (budget.pages >= pagesMax) marquer();
      else blocsDans(doc, blocs, c, style, etat);
    } catch (err) {
      if (!(err instanceof PlafondPages)) throw err;
      marquer();
    }
  } finally {
    doc.removeListener('pageAdded', surPage);
    for (const page of touchees) {
      page.margins.top = originales.top;
      page.margins.bottom = originales.bottom;
    }
  }
}

module.exports = {
  rendreBlocs, STYLE_BLOCS, PAGES_MAX, aNature, propre, LEGENDE_NATURE, PALETTE_DEFAUT, texteSur,
  ensure, configurerStructure, definirSection, repererDoc, dessinerNotes, indexPage,
};
