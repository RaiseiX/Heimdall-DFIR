import * as Y from 'yjs';
import { mentionValide, assainirLibelle, CHEMIN_OCTETS_MAX } from './reportMentionsModele';
import { liensValides, refsDe } from './reportLiensModele';
import { blocValide, copieBloc } from './reportBlocsModele';
import { blocAnalyseValide, copieBlocAnalyse } from './reportAnalysesModele';
import { PASSAGE_NODE, REMOVED_PASSAGE_NODE } from './reportAudienceModel';
import { CALLOUT_NODE, cleanLabel, isCalloutTone } from './reportCallouts';
import { ALIGNEMENTS, BLOCS_MAX, CARACTERES_MAX, COLONNES_MAX, CONFIANCES, COULEURS_PALETTE, EXCEPTIONS_LUES_MAX, ID_SUGGESTION_RE, INVISIBLES_CODE_RE, INVISIBLES_RE, LEGENDE_MAX, LIGNES_MAX, MARQUES, MODELE_MAX, NATURES, NOTE_MAX, PROFONDEUR_MAX, exceptionValide, exceptionValideMemo, lienAutorise, type Alignement, type Bloc, type LigneTableau, type Span } from './reportRichTextModel';

type Parent = Y.XmlFragment | Y.XmlElement;

function ajouterElement(parent: Parent, nom: string, attributs?: Record<string, unknown>): Y.XmlElement {
  const el = new Y.XmlElement(nom);
  parent.insert(parent.length, [el]);
  if (attributs) for (const [k, v] of Object.entries(attributs)) (el as Y.XmlElement<any>).setAttribute(k, v);
  return el;
}

function couleurValide(v: unknown): v is number {
  return typeof v === 'number' && Number.isInteger(v) && v >= 0 && v < COULEURS_PALETTE;
}

function legendeValide(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const nette = v.replace(INVISIBLES_RE, '').trim().slice(0, LEGENDE_MAX);
  return nette ? nette : null;
}

const SHA256_IMAGE_RE = /^[0-9a-f]{64}$/;

function attributsImage(sha256: unknown, largeur: unknown, alignement: unknown, legende: unknown): Record<string, string | number> | null {
  if (typeof sha256 !== 'string' || !SHA256_IMAGE_RE.test(sha256)) return null;
  const attributs: Record<string, string | number> = { sha256 };
  if (typeof largeur === 'number' && Number.isInteger(largeur) && largeur >= 10 && largeur <= 100) attributs.largeur = largeur;
  if (alignement === 'gauche' || alignement === 'droite') attributs.alignement = alignement;
  const nette = legendeValide(legende);
  if (nette) attributs.legende = nette;
  return attributs;
}

function noteLue(v: unknown): string | null {
  if (typeof v !== 'string' || v.length === 0 || v.length > NOTE_MAX) return null;
  const nette = v.replace(INVISIBLES_RE, '');
  return nette ? nette : null;
}

function noteEcrite(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const nette = v.replace(INVISIBLES_RE, '');
  return nette && nette.length <= NOTE_MAX ? nette : null;
}

function alignementValide(v: unknown): v is Alignement {
  return typeof v === 'string' && (ALIGNEMENTS as readonly string[]).includes(v);
}

function formatSpan(span: Span): Record<string, unknown> {
  const attrs: Record<string, unknown> = {};
  for (const marque of MARQUES) if (span[marque]) attrs[marque] = {};
  if (span.superscript) attrs.superscript = {};
  else if (span.subscript) attrs.subscript = {};
  if (couleurValide(span.highlight)) attrs.highlight = { couleur: span.highlight };
  if (typeof span.link === 'string' && lienAutorise(span.link)) attrs.link = { href: span.link };
  if (!span.code && exceptionValide(span.neutralisation)) attrs.neutralisation = { valeur: span.neutralisation.valeur, raison: span.neutralisation.raison };
  if (!span.code && Array.isArray(span.sources) && liensValides({ refs: span.sources })) attrs.source = { refs: refsDe({ refs: span.sources }) };
  if (typeof span.ia === 'string') attrs.ia = { modele: span.ia };
  return attrs;
}

function ecrireMention(parent: Y.XmlElement, span: Span): boolean {
  const m = span.mention;
  if (!m || typeof m !== 'object') return false;
  const candidate = { type: m.type, id: m.id, libelle: span.text, ...(m.empreinte !== undefined ? { empreinte: m.empreinte } : {}) };
  if (!mentionValide(candidate)) return false;
  const el = new Y.XmlElement('mention');
  parent.insert(parent.length, [el]);
  for (const [k, v] of Object.entries(candidate)) (el as Y.XmlElement<any>).setAttribute(k, v as string);
  return true;
}

function ecrireSpans(parent: Y.XmlElement, spans: Span[], avecNotes = true): void {
  for (const span of spans) {
    if (span.note !== undefined) {
      const texte = avecNotes ? noteEcrite(span.note) : null;
      if (texte) ajouterElement(parent, 'footnote', { texte });
      continue;
    }
    if (span.mention && ecrireMention(parent, span)) continue;
    const morceaux = String(span.text ?? '').split('\n');
    morceaux.forEach((morceau, index) => {
      if (index > 0) ajouterElement(parent, 'hardBreak');
      if (!morceau) return;
      const t = new Y.XmlText();
      parent.insert(parent.length, [t]);
      t.insert(0, morceau, formatSpan(span));
    });
  }
}

function ecrireListe(parent: Parent, blocs: Bloc[][], nom: string): void {
  for (const bloc of blocs) {
    const item = ajouterElement(parent, nom);
    ecrireBlocsDans(item, bloc);
  }
}

function ecrireBlocsDans(parent: Parent, blocs: Bloc[]): void {
  for (const b of blocs) {
    switch (b.type) {
      case 'paragraph': {
        const attributs: Record<string, string> = {};
        if (b.nature && NATURES.includes(b.nature)) attributs.nature = b.nature;
        if (b.confiance && CONFIANCES.includes(b.confiance)) attributs.confiance = b.confiance;
        if (alignementValide(b.alignement)) attributs.alignement = b.alignement;
        ecrireSpans(ajouterElement(parent, 'paragraph', attributs), b.spans);
        break;
      }
      case 'heading': {
        const attributs: Record<string, string | number> = { level: b.level };
        if (alignementValide(b.alignement)) attributs.alignement = b.alignement;
        ecrireSpans(ajouterElement(parent, 'heading', attributs), b.spans, false);
        break;
      }
      case 'pageBreak':
        ajouterElement(parent, 'pageBreak');
        break;
      case 'image': {
        if (!(parent instanceof Y.XmlFragment)) break;
        const attributs = attributsImage(b.sha256, b.largeur, b.alignement, b.legende);
        if (attributs) ajouterElement(parent, 'image', attributs);
        break;
      }
      case 'blocSource': {
        if (!(parent instanceof Y.XmlFragment) || !blocValide(b.bloc)) break;
        const el = ajouterElement(parent, 'blocSource');
        const copie = copieBloc(b.bloc);
        for (const [k, v] of Object.entries(copie)) (el as Y.XmlElement<any>).setAttribute(k, v as any);
        break;
      }
      case 'blocAnalyse': {
        if (!(parent instanceof Y.XmlFragment) || !blocAnalyseValide(b.analyse)) break;
        const el = ajouterElement(parent, 'blocAnalyse');
        const copie = copieBlocAnalyse(b.analyse);
        for (const [k, v] of Object.entries(copie)) (el as Y.XmlElement<any>).setAttribute(k, v as any);
        break;
      }
      case 'bulletList':
      case 'orderedList':
        ecrireListe(ajouterElement(parent, b.type), b.items, 'listItem');
        break;
      case 'taskList': {
        const liste = ajouterElement(parent, 'taskList');
        for (const it of b.items) {
          const item = ajouterElement(liste, 'taskItem', { checked: it.checked });
          ecrireBlocsDans(item, it.blocs);
        }
        break;
      }
      case 'blockquote':
        ecrireBlocsDans(ajouterElement(parent, 'blockquote'), b.blocs);
        break;
      case 'callout': {
        if (parent instanceof Y.XmlElement) break;
        ecrireBlocsDans(ajouterElement(parent, CALLOUT_NODE, { title: cleanLabel(b.title), tone: isCalloutTone(b.tone) ? b.tone : 'neutral' }), b.blocs);
        break;
      }
      case 'codeBlock': {
        const code = ajouterElement(parent, 'codeBlock');
        if (b.text) {
          const t = new Y.XmlText();
          code.insert(0, [t]);
          t.insert(0, b.text);
        }
        break;
      }
      case 'table': {
        const legende = legendeValide(b.legende);
        const table = ajouterElement(parent, 'table', legende ? { legende } : undefined);
        const largeurs = Array.isArray(b.largeurs) ? b.largeurs : [];
        for (const row of b.rows) {
          const tr = ajouterElement(table, 'tableRow');
          let colonne = 0;
          row.cells.forEach((cell, i) => {
            const attrs: Record<string, unknown> = {};
            const portee = Array.isArray(row.portees) && Number.isInteger(row.portees[i]) && row.portees[i] > 1 ? Math.min(row.portees[i], COLONNES_MAX) : 1;
            if (portee > 1) attrs.colspan = portee;
            const fond = Array.isArray(row.fonds) ? row.fonds[i] : null;
            if (couleurValide(fond)) attrs.fond = fond;
            const largeursCellule = largeurs.slice(colonne, colonne + portee);
            if (largeursCellule.length === portee && largeursCellule.some((x) => Number.isInteger(x) && x > 0)) {
              attrs.colwidth = largeursCellule.map((x) => (Number.isInteger(x) && x > 0 && x <= 10000 ? x : 0));
            }
            colonne += portee;
            const td = ajouterElement(tr, row.header ? 'tableHeader' : 'tableCell', attrs);
            ecrireSpans(ajouterElement(td, 'paragraph'), cell);
          });
        }
        break;
      }
      default:
        break;
    }
  }
}

export function ecrireBlocs(fragment: Y.XmlFragment, blocs: Bloc[]): void {
  const faire = () => {
    if (fragment.length > 0) fragment.delete(0, fragment.length);
    ecrireBlocsDans(fragment, blocs);
  };
  if (fragment.doc) fragment.doc.transact(faire);
  else faire();
}

type Etat = { blocs: number; caracteres: number; tronque: boolean; exceptions: number };

function prendre(etat: Etat, texte: string): string {
  if (etat.tronque) return '';
  const reste = CARACTERES_MAX - etat.caracteres;
  if (texte.length > reste) {
    etat.tronque = true;
    etat.caracteres = CARACTERES_MAX;
    return texte.slice(0, Math.max(0, reste));
  }
  etat.caracteres += texte.length;
  return texte;
}

function compter(etat: Etat): boolean {
  if (etat.blocs >= BLOCS_MAX) {
    etat.tronque = true;
    return false;
  }
  etat.blocs += 1;
  return true;
}

function attributsDe(noeud: Y.XmlElement): Record<string, unknown> {
  try {
    return noeud.getAttributes() as Record<string, unknown>;
  } catch {
    return {};
  }
}

function marquesDe(attributs: Record<string, any> | undefined, etat: Etat): Omit<Span, 'text'> {
  const marques: Omit<Span, 'text'> = {};
  if (!attributs || typeof attributs !== 'object') return marques;
  for (const marque of MARQUES) if (attributs[marque] !== undefined && attributs[marque] !== null) marques[marque] = true;
  if (attributs.superscript !== undefined && attributs.superscript !== null) marques.superscript = true;
  else if (attributs.subscript !== undefined && attributs.subscript !== null) marques.subscript = true;
  const surlignage = attributs.highlight;
  if (surlignage && typeof surlignage === 'object' && couleurValide(surlignage.couleur)) marques.highlight = surlignage.couleur;
  const href = attributs.link && typeof attributs.link === 'object' ? attributs.link.href : undefined;
  if (typeof href === 'string' && lienAutorise(href)) marques.link = href;
  if (marques.code !== true && attributs.neutralisation !== undefined && attributs.neutralisation !== null && etat.exceptions < EXCEPTIONS_LUES_MAX) {
    etat.exceptions += 1;
    if (exceptionValideMemo(attributs.neutralisation)) {
      marques.neutralisation = { valeur: attributs.neutralisation.valeur, raison: attributs.neutralisation.raison };
    }
  }
  if (marques.code !== true && attributs.source !== undefined && attributs.source !== null) {
    const sources = refsDe(attributs.source);
    if (sources.length > 0) marques.sources = sources;
  }
  if (attributs.ia !== undefined && attributs.ia !== null) {
    const modele = typeof attributs.ia === 'object' ? attributs.ia.modele : undefined;
    marques.ia = typeof modele === 'string' ? modele.replace(INVISIBLES_RE, '').slice(0, MODELE_MAX) : '';
  }
  const suggestion = attributs.suggestion;
  if (suggestion && typeof suggestion === 'object' && (suggestion.t === 'ajout' || suggestion.t === 'retrait')) {
    marques.suggestion = suggestion.t;
    if (typeof suggestion.id === 'string' && ID_SUGGESTION_RE.test(suggestion.id)) marques.suggestionId = suggestion.id;
  }
  return marques;
}

function lireSpans(noeud: Y.XmlElement, etat: Etat, avecNotes = true): Span[] {
  const spans: Span[] = [];
  for (const enfant of noeud.toArray()) {
    if (etat.tronque) break;
    if (enfant instanceof Y.XmlText) {
      for (const op of enfant.toDelta() as { insert?: unknown; attributes?: Record<string, unknown> }[]) {
        if (typeof op.insert !== 'string') continue;
        const propre = prendre(etat, op.insert.replace(INVISIBLES_RE, ''));
        if (propre) spans.push({ text: propre, ...marquesDe(op.attributes, etat) });
        if (etat.tronque) break;
      }
    } else if (enfant instanceof Y.XmlElement && enfant.nodeName === 'hardBreak') {
      const saut = prendre(etat, '\n');
      if (saut) spans.push({ text: saut });
    } else if (enfant instanceof Y.XmlElement && enfant.nodeName === 'footnote') {
      if (!avecNotes) continue;
      const note = noteLue(attributsDe(enfant).texte);
      if (note === null) continue;
      if (prendre(etat, note) !== note) break;
      spans.push({ text: '', note });
    } else if (enfant instanceof Y.XmlElement && enfant.nodeName === 'mention') {
      const attributs = attributsDe(enfant);
      if (!mentionValide(attributs)) continue;
      const libelle = attributs.type === 'chemin' ? assainirLibelle(attributs.libelle, CHEMIN_OCTETS_MAX) : assainirLibelle(attributs.libelle);
      const pris = prendre(etat, libelle);
      if (pris !== libelle) break;
      const mention: NonNullable<Span['mention']> = { type: attributs.type, id: attributs.id };
      if (attributs.empreinte !== undefined) mention.empreinte = attributs.empreinte;
      spans.push({ text: libelle, mention });
    }
  }
  return spans;
}

function texteBrut(noeud: Y.XmlElement): string {
  let texte = '';
  for (const enfant of noeud.toArray()) {
    if (enfant instanceof Y.XmlText) {
      for (const op of enfant.toDelta() as { insert?: unknown }[]) {
        if (typeof op.insert === 'string') texte += op.insert;
      }
    }
  }
  return texte.replace(INVISIBLES_CODE_RE, '');
}

function lireEnfants(parent: Parent, profondeur: number, etat: Etat): Bloc[] {
  const blocs: Bloc[] = [];
  if (profondeur > PROFONDEUR_MAX) return blocs;
  // Passages are only valid at the fragment root; nested ones are ignored.
  const enfants = parent instanceof Y.XmlElement ? parent.toArray() : parent.toArray().flatMap((n) => (
    n instanceof Y.XmlElement && n.nodeName === PASSAGE_NODE ? n.toArray() : [n]
  ));
  for (const enfant of enfants) {
    if (etat.tronque) break;
    if (!(enfant instanceof Y.XmlElement)) continue;
    // Nested callouts and page breaks cannot be framed; the validator refuses them.
    if (parent instanceof Y.XmlElement && parent.nodeName === CALLOUT_NODE && (enfant.nodeName === CALLOUT_NODE || enfant.nodeName === 'pageBreak')) continue;
    const bloc = lireBloc(enfant, profondeur, etat);
    if (!bloc) continue;
    if (etat.blocs >= BLOCS_MAX && !etat.tronque) {
      etat.tronque = true;
      break;
    }
    etat.blocs += 1;
    blocs.push(bloc);
  }
  return blocs;
}

function lireBloc(noeud: Y.XmlElement, profondeur: number, etat: Etat): Bloc | null {
  switch (noeud.nodeName) {
    case 'paragraph': {
      const attributs = attributsDe(noeud);
      const bloc: Bloc = { type: 'paragraph', spans: lireSpans(noeud, etat) };
      const nature = NATURES.find((n) => n === attributs.nature);
      const confiance = CONFIANCES.find((c) => c === attributs.confiance);
      if (nature) bloc.nature = nature;
      if (confiance) bloc.confiance = confiance;
      if (alignementValide(attributs.alignement)) bloc.alignement = attributs.alignement;
      return bloc;
    }
    case 'heading': {
      const niveau = Number(attributsDe(noeud).level);
      const level = (niveau === 1 || niveau === 2 || niveau === 3 ? niveau : 1) as 1 | 2 | 3;
      const titre: Bloc = { type: 'heading', level, spans: lireSpans(noeud, etat, false) };
      const alignement = attributsDe(noeud).alignement;
      if (alignementValide(alignement)) titre.alignement = alignement;
      return titre;
    }
    case 'pageBreak':
      return profondeur === 1 ? { type: 'pageBreak' } : null;
    case REMOVED_PASSAGE_NODE:
      return profondeur === 1 ? { type: 'removedPassage' } : null;
    case 'image': {
      if (profondeur !== 1) return null;
      const a = attributsDe(noeud);
      const attributs = attributsImage(a.sha256, a.largeur, a.alignement, a.legende);
      return attributs ? { type: 'image', ...attributs } as Bloc : null;
    }
    case 'blocSource': {
      if (profondeur !== 1) return null;
      const a = attributsDe(noeud);
      return blocValide(a) ? { type: 'blocSource', bloc: copieBloc(a) } : null;
    }
    case 'blocAnalyse': {
      if (profondeur !== 1) return null;
      const a = attributsDe(noeud);
      return blocAnalyseValide(a) ? { type: 'blocAnalyse', analyse: copieBlocAnalyse(a) } : null;
    }
    case 'bulletList':
    case 'orderedList': {
      const items: Bloc[][] = [];
      for (const it of noeud.toArray()) {
        if (etat.tronque) break;
        if (it instanceof Y.XmlElement && it.nodeName === 'listItem') {
          if (!compter(etat)) break;
          items.push(lireEnfants(it, profondeur + 1, etat));
        }
      }
      return { type: noeud.nodeName, items };
    }
    case 'taskList': {
      const items: { checked: boolean; blocs: Bloc[] }[] = [];
      for (const it of noeud.toArray()) {
        if (etat.tronque) break;
        if (it instanceof Y.XmlElement && it.nodeName === 'taskItem') {
          if (!compter(etat)) break;
          const coche = attributsDe(it).checked;
          items.push({ checked: coche === true || coche === 'true', blocs: lireEnfants(it, profondeur + 1, etat) });
        }
      }
      return { type: 'taskList', items };
    }
    case 'blockquote':
      return { type: 'blockquote', blocs: lireEnfants(noeud, profondeur + 1, etat) };
    case CALLOUT_NODE: {
      if (profondeur !== 1) return null;
      const { title, tone } = attributsDe(noeud);
      return { type: 'callout', title: cleanLabel(title), tone: isCalloutTone(tone) ? tone : 'neutral', blocs: lireEnfants(noeud, profondeur, etat) };
    }
    case 'codeBlock':
      return { type: 'codeBlock', text: prendre(etat, texteBrut(noeud)) };
    case 'table': {
      const rows: LigneTableau[] = [];
      const largeurs: number[] = [];
      let lignesTronquees = false;
      for (const tr of noeud.toArray()) {
        if (etat.tronque) break;
        if (!(tr instanceof Y.XmlElement) || tr.nodeName !== 'tableRow') continue;
        if (rows.length >= LIGNES_MAX) {
          lignesTronquees = true;
          break;
        }
        if (!compter(etat)) break;
        const cells: Span[][] = [];
        const fonds: (number | null)[] = [];
        const portees: number[] = [];
        let header = false;
        let colonne = 0;
        for (const td of tr.toArray()) {
          if (etat.tronque || cells.length >= COLONNES_MAX) break;
          if (!(td instanceof Y.XmlElement) || (td.nodeName !== 'tableCell' && td.nodeName !== 'tableHeader')) continue;
          if (td.nodeName === 'tableHeader') header = true;
          const attributs = attributsDe(td);
          const portee = Number.isInteger(attributs.colspan) && (attributs.colspan as number) > 1 ? Math.min(attributs.colspan as number, COLONNES_MAX) : 1;
          fonds.push(couleurValide(attributs.fond) ? attributs.fond : null);
          portees.push(portee);
          if (Array.isArray(attributs.colwidth)) {
            attributs.colwidth.slice(0, portee).forEach((x: unknown, k: number) => {
              const col = colonne + k;
              if (col < COLONNES_MAX && Number.isInteger(x) && (x as number) > 0 && (x as number) <= 10000 && !largeurs[col]) largeurs[col] = x as number;
            });
          }
          colonne += portee;
          const spans: Span[] = [];
          for (const p of td.toArray()) {
            if (!(p instanceof Y.XmlElement) || p.nodeName !== 'paragraph') continue;
            if (spans.length > 0) {
              const saut = prendre(etat, '\n');
              if (saut) spans.push({ text: saut });
            }
            spans.push(...lireSpans(p, etat));
          }
          cells.push(spans);
        }
        const ligne: LigneTableau = { header, cells };
        if (fonds.some((f) => f !== null)) ligne.fonds = fonds;
        if (portees.some((x) => x > 1)) ligne.portees = portees;
        rows.push(ligne);
      }
      const table: Bloc = { type: 'table', rows };
      if (largeurs.some((x) => x > 0)) {
        const complet: number[] = [];
        for (let i = 0; i < largeurs.length; i += 1) complet.push(largeurs[i] || 0);
        table.largeurs = complet;
      }
      const legende = legendeValide(attributsDe(noeud).legende);
      if (legende) table.legende = legende;
      if (lignesTronquees) table.tronque = true;
      return table;
    }
    default:
      return null;
  }
}

export function lireBlocs(fragment: Y.XmlFragment): Bloc[] {
  const etat: Etat = { blocs: 0, caracteres: 0, tronque: false, exceptions: 0 };
  const blocs = lireEnfants(fragment, 1, etat);
  if (etat.tronque) blocs.push({ type: 'tronque' });
  return blocs;
}
