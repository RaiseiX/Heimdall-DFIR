import { FRAGMENT } from './fragment.js';
import { getSchema, mergeAttributes } from '@tiptap/core';
import StarterKit from '@tiptap/starter-kit';
import { Table, TableRow, TableHeader, TableCell } from '@tiptap/extension-table';
import { TaskList } from '@tiptap/extension-task-list';
import { TaskItem } from '@tiptap/extension-task-item';
import { Placeholder } from '@tiptap/extensions';
import Collaboration from '@tiptap/extension-collaboration';
import CollaborationCaret from '@tiptap/extension-collaboration-caret';
import { LienRapport } from './lienRapport.js';
import { MarqueIa } from './marqueIa.js';
import { NatureParagraphe } from './natureParagraphe.js';
import { Mention } from './mentionRapport.js';
import { ExceptionNeutralisation } from './exceptionNeutralisation.js';
import { ExtensionSource } from './lienSource.js';
import { SuggestionRapport } from './suggestionRapport.js';
import { AlignementTexte } from './alignementTexte.js';
import { Exposant, Indice, Surlignage } from './marquesTexte.js';
import { SautPage } from './sautPage.js';
import { TableauxRapport } from './tableauxRapport.js';
import { ImageRapport } from './imageRapport.js';
import { NoteBasPage } from './noteBasPage.js';
import { BlocSource } from './blocSource.js';
import { BlocAnalyse } from './blocAnalyse.js';
import { TitresNumerotes } from './titresNumerotes.js';
import { compterFragment } from './compteursDocument.js';
import { RestrictedPassage } from './restrictedPassage.js';
import { Callout } from './callout.js';

export { FRAGMENT };

const DECALAGE_TITRE = 3;
const SANS_RACCOURCI = new Set(['paragraph', 'strike']);

function sansRaccourcisAlt(parent) {
  const raccourcis = { ...(parent || {}) };
  delete raccourcis['Mod-Alt-c'];
  return raccourcis;
}

function adapter(ext) {
  if (SANS_RACCOURCI.has(ext.name)) {
    return ext.extend({ addKeyboardShortcuts: () => ({}) }).configure(ext.options);
  }
  if (ext.name === 'doc') {
    return ext.extend({ content: '(block|pageBreak|image|blocSource|blocAnalyse|callout|restrictedPassage)+' }).configure(ext.options);
  }
  if (ext.name === 'codeBlock') {
    return ext.extend({
      addKeyboardShortcuts() { return sansRaccourcisAlt(this.parent?.()); },
    }).configure(ext.options);
  }
  if (ext.name === 'heading') {
    return ext.extend({
      addKeyboardShortcuts: () => ({}),
      parseHTML() {
        const niveaux = this.options.levels;
        return [
          ...niveaux.map((level) => ({ tag: `h${level + DECALAGE_TITRE}`, attrs: { level } })),
          { tag: 'h1', attrs: { level: niveaux[0] } },
          { tag: 'h2', attrs: { level: niveaux[0] } },
          { tag: 'h3', attrs: { level: niveaux[0] } },
        ];
      },
      renderHTML({ node, HTMLAttributes }) {
        const niveaux = this.options.levels;
        const niveau = niveaux.includes(node.attrs.level) ? node.attrs.level : niveaux[0];
        return [`h${niveau + DECALAGE_TITRE}`, mergeAttributes(this.options.HTMLAttributes, HTMLAttributes), 0];
      },
    }).configure(ext.options);
  }
  return ext;
}

const StarterKitRapport = StarterKit.extend({
  addExtensions() {
    return this.parent().map(adapter);
  },
});

export function extensionsRapport({ fragment, doc, awareness, renderCaret, placeholder, libelleRepere, libelleSautPage, libelleTableau, libelleFigure, vueImage, caseId, decalageFigures, decalageTableaux, libelleNote, decalageNotes, surNote, titresNumerotes, vueBloc, vueAnalyse, blocModifiable, restrictedPassage, callout } = {}) {
  const extensions = [
    StarterKitRapport.configure({
      undoRedo: false,
      heading: { levels: [1, 2, 3] },
      codeBlock: { defaultLanguage: null, languageClassPrefix: null },
      link: false,
      horizontalRule: false,
      dropcursor: false,
      trailingNode: false,
    }),
    LienRapport,
    MarqueIa,
    Mention.configure({ caseId: caseId || null }),
    NatureParagraphe.configure({ libelle: libelleRepere || null }),
    AlignementTexte,
    Exposant,
    Indice,
    Surlignage,
    ExceptionNeutralisation,
    ExtensionSource,
    SuggestionRapport,
    SautPage.configure({ libelle: libelleSautPage || '' }),
    Table.configure({ resizable: true, cellMinWidth: 40 }),
    TableauxRapport.configure({ libelle: libelleTableau || '', decalage: decalageTableaux || null }),
    ImageRapport.configure({ caseId: caseId || null, libelle: libelleFigure || '', vue: vueImage || null, decalage: decalageFigures || null }),
    BlocSource.configure({ caseId: caseId || null, vue: vueBloc || null, modifiable: blocModifiable || null }),
    BlocAnalyse.configure({ caseId: caseId || null, vue: vueAnalyse || null, modifiable: blocModifiable || null }),
    NoteBasPage.configure({ libelle: libelleNote || '', decalage: decalageNotes || null, onOuvrir: surNote || null }),
    TitresNumerotes.configure({ actif: titresNumerotes || null }),
    RestrictedPassage.configure(restrictedPassage || {}),
    Callout.configure(callout || {}),
    TableRow,
    TableHeader,
    TableCell,
    TaskList,
    TaskItem.configure({ nested: true }),
    Placeholder.configure({ placeholder: placeholder || '' }),
  ];
  if (doc && fragment) {
    extensions.push(Collaboration.configure({ document: doc, field: fragment }));
    if (awareness) {
      const options = { provider: { awareness } };
      if (renderCaret) options.render = renderCaret;
      extensions.push(CollaborationCaret.configure(options));
    }
  }
  return extensions;
}

export function decalagesSections(doc, cles) {
  const decalages = {};
  let figures = 0;
  let tableaux = 0;
  let notes = 0;
  (cles || []).forEach((cle) => {
    decalages[cle] = { figures, tableaux, notes };
    if (!doc) return;
    const compte = compterFragment(doc.getXmlFragment(FRAGMENT(cle)));
    figures += compte.figures;
    tableaux += compte.tableaux;
    notes += compte.notes;
  });
  return decalages;
}

export function schemaRapport() {
  return getSchema(extensionsRapport());
}
