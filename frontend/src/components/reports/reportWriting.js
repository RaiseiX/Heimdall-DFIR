import * as Y from 'yjs';
import { prosemirrorJSONToYXmlFragment } from '@tiptap/y-tiptap';
import { FRAGMENT, schemaRapport } from './collab/richTextSchema.js';
import { texteVersContenu } from './collab/texteVersContenu.js';
import { REPORT_KEYS, TEMPLATE_KEYS } from './sections/customSections';
import { lienSur } from '../../utils/safeUrl.js';
import { extraireSources } from '../../utils/notebookSource.js';

export const SECTIONS_RAPPORT = [
  'executive_summary', 'key_findings', 'ioc_analysis',
  'mitre_analysis', 'timeline_narrative', 'recommendations',
];

export const NOTE_ANALYSTE = 'analyst_note';

export function decouperEntrees(markdown) {
  const texte = String(markdown || '').replace(/\r\n/g, '\n');
  const morceaux = texte.split(/^(?=## )/m);
  const entrees = [];
  morceaux.forEach((morceau, i) => {
    const propre = morceau.trim();
    if (!propre) return;
    const titre = propre.startsWith('## ') ? propre.split('\n', 1)[0].slice(3).trim() : null;
    entrees.push({ id: `e${i}`, titre, texte: propre });
  });
  return entrees;
}

const CLES_NARRATIF = [...SECTIONS_RAPPORT, NOTE_ANALYSTE];

function fragmentDe(doc, cle) {
  return doc.getXmlFragment(FRAGMENT(cle));
}

function texteDe(noeud) {
  if (noeud instanceof Y.XmlText) {
    return noeud.toDelta().map((d) => (typeof d.insert === 'string' ? d.insert : '')).join('');
  }
  if (noeud instanceof Y.XmlElement) {
    if (noeud.nodeName === 'hardBreak') return ' ';
    return noeud.toArray().map(texteDe).join('');
  }
  return '';
}

export function sectionVide(doc, cle) {
  if (!doc) return true;
  return fragmentDe(doc, cle).toArray().every((n) => (
    n instanceof Y.XmlElement && n.nodeName === 'paragraph' && !texteDe(n).trim()
  ));
}

function marquerIa(noeud, modele) {
  if (noeud.type === 'text') {
    const marks = [...(noeud.marks || []), { type: 'ia', attrs: { modele: modele || null } }];
    return { ...noeud, marks };
  }
  if (!noeud.content) return noeud;
  return { ...noeud, content: noeud.content.map((n) => marquerIa(n, modele)) };
}

function avecSource(contenu, source) {
  const href = source && typeof source.href === 'string' ? lienSur(source.href) : null;
  if (!href) return contenu;
  const label = String(source.label || '').trim() || href;
  const lien = { type: 'text', text: label, marks: [{ type: 'link', attrs: { href } }] };
  const blocs = [...contenu.content];
  const dernier = blocs[blocs.length - 1];
  if (dernier && dernier.type === 'paragraph') {
    const espace = dernier.content && dernier.content.length ? [{ type: 'text', text: ' ' }] : [];
    blocs[blocs.length - 1] = { ...dernier, content: [...(dernier.content || []), ...espace, lien] };
  } else {
    blocs.push({ type: 'paragraph', content: [lien] });
  }
  return { ...contenu, content: blocs };
}

function remplirFragment(fragment, contenu) {
  prosemirrorJSONToYXmlFragment(schemaRapport(), contenu, fragment);
}

export const TYPE_ENTREE = 'application/x-heimdall-entree';
const TAILLE_MAX_ENTREE = 200000;

function contenuSansSource(texte, source) {
  const reste = texte
    .replace(source.texte, '')
    .replace(/^[ \t]+$/gm, '')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
  return reste || null;
}

export function preparerEntree(texte) {
  const brut = String(texte || '');
  const premiere = extraireSources(brut)[0];
  const reste = premiere ? contenuSansSource(brut, premiere) : null;
  if (!reste) return { texte: brut, source: undefined };
  return { texte: reste, source: { href: premiere.chemin, label: premiere.libelle } };
}

export function contenuInsertion(texte, source) {
  const brut = String(texte || '').trim();
  if (!brut) return null;
  return avecSource(texteVersContenu(brut), source);
}

export function lireEntreeDeposee(transfert) {
  if (!transfert || typeof transfert.getData !== 'function') return null;
  try {
    const brut = transfert.getData(TYPE_ENTREE);
    if (typeof brut !== 'string' || !brut || brut.length > TAILLE_MAX_ENTREE) return null;
    const donnees = JSON.parse(brut);
    if (!donnees || typeof donnees.texte !== 'string' || !donnees.texte.trim()) return null;
    return { texte: donnees.texte };
  } catch {
    return null;
  }
}

export function insererDansSection(doc, cle, texte, source) {
  const brut = String(texte || '').trim();
  if (!doc || !brut) return false;
  const contenu = avecSource(texteVersContenu(brut), source);
  const brouillon = new Y.Doc();
  const temporaire = brouillon.getXmlFragment('tmp');
  remplirFragment(temporaire, contenu);
  const nouveaux = temporaire.toArray().map((n) => n.clone());
  doc.transact(() => {
    const fragment = fragmentDe(doc, cle);
    if (fragment.length && sectionVide(doc, cle)) fragment.delete(0, fragment.length);
    fragment.insert(fragment.length, nouveaux);
  });
  brouillon.destroy();
  return true;
}

export function preRemplir(doc, narratif, { forcer = [], modele = null } = {}) {
  const remplies = [];
  const conflits = [];
  if (!doc || !narratif) return { remplies, conflits };
  doc.transact(() => {
    for (const cle of CLES_NARRATIF) {
      const propose = String(narratif[cle] || '').trim();
      if (!propose) continue;
      if (!sectionVide(doc, cle) && !forcer.includes(cle)) { conflits.push(cle); continue; }
      const contenu = texteVersContenu(propose);
      const marque = { ...contenu, content: contenu.content.map((n) => marquerIa(n, modele)) };
      remplirFragment(fragmentDe(doc, cle), marque);
      remplies.push(cle);
    }
    if (remplies.length) {
      const meta = doc.getMap('meta');
      meta.set('ia_utilisee', true);
      if (modele) meta.set('ia_modele', modele);
    }
  });
  return { remplies, conflits };
}

export function validerIa(editor, { toutLaSection = false } = {}) {
  if (!editor) return false;
  if (toutLaSection) {
    const { from, to } = editor.state.selection;
    return editor.chain().selectAll().unsetMark('ia').setTextSelection({ from, to }).run();
  }
  return editor.chain().unsetMark('ia').run();
}

export function optionsDeGeneration({ aiEnabled, templateId, sections, audience, tlp, pseudonymize }) {
  const opts = templateId ? { templateId } : { sections };
  if (audience) opts.audience = audience;
  if (tlp) opts.tlp = tlp;
  if (typeof pseudonymize === 'boolean') opts.pseudonymize = pseudonymize;
  opts.use_ai = !!aiEnabled;
  opts.use_draft = true;
  return opts;
}

export function hasRestrictedContent(doc) {
  return Boolean(doc) && [...CLES_NARRATIF, ...REPORT_KEYS, ...TEMPLATE_KEYS].some((key) => fragmentDe(doc, key).toArray().some((n) => n.nodeName === 'restrictedPassage'));
}
