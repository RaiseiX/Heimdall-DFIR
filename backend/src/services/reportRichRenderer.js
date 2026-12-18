'use strict';
const { MX, CW, geoDe, INK, SUB, FAINT, HAIR, PANEL, F, FB, FI, FBI, FM, FMB, ensure } = require('./reportPdfTheme');
const { nettoyerTexteUnicode } = require('./reportTexte');

const PAGES_MAX = 200;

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

function ecrireSpans(doc, spans, x, y, largeur, style, ctx = {}) {
  const liste = (spans || []).filter((s) => s && s.text !== undefined && propre(s.text, style) !== '');
  if (!liste.length) return false;
  const taille = ctx.taille || style.taille;
  const align = ALIGNEMENT_PDF[ctx.alignement];
  const decale = liste.some((s) => s.superscript || s.subscript);
  const surlignes = liste.some((s) => couleurSurlignage(s, style));
  const etatSurlignage = { courant: null };
  const retirer = surlignes ? installerSurlignage(doc, etatSurlignage) : null;
  try {
    liste.forEach((s, i) => {
      const lien = typeof s.link === 'string' && LIEN_HTTP.test(s.link) ? s.link : null;
      const tailleBase = s.code ? Math.min(taille, style.tailleCode + 1) : taille;
      const surligne = couleurSurlignage(s, style);
      const marque = s.superscript ? 1 : s.subscript ? -1 : 0;
      const police = policeSpan(s, style, ctx);
      doc.font(police).fontSize(tailleBase);
      const montee = decale ? doc._font.ascender * tailleBase / 1000 : 0;
      const tailleSpan = marque ? tailleBase * FACTEUR_MARQUE : tailleBase;
      const couleurTexte = lien ? style.couleurs.lien : (surligne ? surligne.texte : (ctx.couleur || style.couleurs.texte));
      doc.font(police).fontSize(tailleSpan).fillColor(couleurTexte);
      const opts = {
        width: largeur,
        lineGap: ecartLigne(doc, style, tailleSpan),
        continued: i < liste.length - 1,
        underline: !!(s.underline || lien),
        strike: !!s.strike,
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
    });
  } finally {
    if (retirer) retirer();
  }
  return true;
}

function texteBrut(spans, style) {
  return (spans || []).map((s) => propre(s && s.text, style)).join('');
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
      case 'blockquote': return aNature(b.blocs);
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
  ensure(doc, hauteurLigne(doc, style) * 2 + (nature ? hauteurLigne(doc, style, TAILLE_REPERE) + ESPACE_REPERE : 0));
  if (nature) repere(doc, nature, bloc.confiance, c, style);
  const ctx = nature === 'hypothese' ? { italique: true } : {};
  if (bloc.alignement) ctx.alignement = bloc.alignement;
  ecrireSpans(doc, spans, c.x, doc.y, c.largeur, style, ctx);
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
  ecrireSpans(doc, bloc.spans, c.x, doc.y, c.largeur, style, ctx);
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

function tableau(doc, bloc, c, style) {
  const rows = bloc.rows || [];
  const n = rows.reduce((mx, r) => Math.max(mx, (r.cells || []).length), 0);
  if (!n) {
    if (bloc.tronque) tronque(doc, c, style);
    return;
  }
  const w = c.largeur / n;
  const p = style.margeCellule;
  for (const row of rows) {
    const ctx = row.header ? { gras: true } : {};
    let h = 0;
    for (let i = 0; i < n; i++) {
      h = Math.max(h, hauteurSpans(doc, (row.cells || [])[i], w - p * 2, style, ctx));
    }
    h = Math.max(h, hauteurLigne(doc, style)) + p * 2;
    ensure(doc, h);
    const y = doc.y;
    if (row.header) doc.save().rect(c.x, y, c.largeur, h).fillColor(style.couleurs.fond).fill().restore();
    for (let i = 0; i < n; i++) {
      ecrireSpans(doc, (row.cells || [])[i], c.x + i * w + p, y + p, w - p * 2, style, ctx);
    }
    doc.save().moveTo(c.x, y + h).lineTo(c.x + c.largeur, y + h).lineWidth(0.5).strokeColor(style.couleurs.filet).stroke().restore();
    doc.y = y + h;
  }
  doc.y += style.espaceBloc;
  if (bloc.tronque) tronque(doc, c, style);
}

function sautDePage(doc) {
  if (doc.y > geoDe(doc).TOP) doc.addPage();
}

function tronque(doc, c, style) {
  ensure(doc, hauteurLigne(doc, style) * 2);
  ecrireSpans(doc, [{ text: '[texte tronqué]', italic: true }], c.x, doc.y, c.largeur, style, { couleur: style.couleurs.secondaire });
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
      case 'codeBlock': code(doc, bloc, c, style); break;
      case 'table': tableau(doc, bloc, c, style); break;
      case 'tronque': tronque(doc, c, style); break;
      case 'pageBreak': sautDePage(doc); break;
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
    doc.page.margins.bottom = g.PH - g.BOTTOM;
  };
  const budget = style.budget || { pages: 0, max: PAGES_MAX, marque: false };
  const pagesMax = style.pagesMax || budget.max;
  const etat = { pages: 0 };
  const c = { x: style.x, largeur: style.largeur };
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

module.exports = { rendreBlocs, STYLE_BLOCS, PAGES_MAX, aNature, LEGENDE_NATURE, PALETTE_DEFAUT, texteSur };
