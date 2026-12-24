import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useEditor, EditorContent } from '@tiptap/react';
import { ChevronDown } from 'lucide-react';
import { extensionsRapport, FRAGMENT } from '../collab/richTextSchema';
import { rafraichirNumerotation } from '../collab/imageRapport';
import { validerIa, TYPE_ENTREE, insererDansSection, lireEntreeDeposee } from '../reportWriting';
import { creerCurseur, creerSelection } from './curseur';
import { etatSection, libelleEtat, plagesIa, sectionSansContenu } from './etatSection';
import { validerPlages, retirerPlages } from './retraitIa';
import PassageIa from './PassageIa';
import BulleSelection from './BulleSelection';
import BarreTableau from './BarreTableau';
import BarreImage from './BarreImage';
import { CollageImage } from './collageImage';
import { rendreVueImage } from './VueImage';
import { rendreVueBloc } from './VueBlocSource';
import { rendreVueAnalyse } from './VueBlocAnalyse';
import MenuSlash, { idOption } from './MenuSlash';
import { CommandeSlash } from './commandeSlash';
import MenuMention, { idOptionMention } from './MenuMention';
import FicheMention from './FicheMention';
import FicheIndicateur from './FicheIndicateur';
import FicheLien from './FicheLien';
import SelecteurSource from './SelecteurSource';
import { ResolutionLiens } from './resolutionLiens';
import { poserSource, ajouterRefs, retirerRef, retirerSource, marquerVerifie, liensSur, cleRefs, REFS_MAX } from '../collab/lienSource';
import { TONES } from '../collab/calloutTones.js';
import CustomSectionControls, { SectionTitleField } from '../sections/CustomSectionControls';
import './source.css';
import { ExtensionIndicateurs, rafraichirIndicateurs } from './extensionIndicateurs';
import { useConfianceNeutralisation } from './useConfianceNeutralisation';
import { poserException, retirerException } from '../collab/exceptionNeutralisation';
import { CommandeMention, insererMention, remplacerParArobase } from './commandeMention';
import { ResolutionMentions } from './resolutionMentions';
import { lienMention } from './lienMention';
import { useRechercheMentions, FILTRES } from './useRechercheMentions';
import { reportsAPI } from '../../../utils/api';
import './mention.css';
import './indicateur.css';
import { COMMANDES, filtrerCommandes } from './commandes';
import { libelleRepere } from './repere';
import './repere.css';
import './texteRiche.css';
import { ExtensionRelecture } from '../relecture/extensionRelecture';
import '../relecture/relecture.css';
import { ExtensionSuggestion } from './extensionSuggestion';
import useRevue from './useRevue';
import { restrictionLabel } from '../collab/restriction.js';
import { refreshPassages } from '../collab/restrictedPassage.js';
import './restriction.css';
import './suggestion.css';

const DELAI_SURVOL_MS = 150;
const DELAI_MASQUE_MS = 280;
const RECT_NUL = { top: 0, bottom: 0, left: 0, width: 0 };

function rectDe(editor, from, to) {
  try {
    const a = editor.view.coordsAtPos(from);
    const b = editor.view.coordsAtPos(to);
    return { top: Math.min(a.top, b.top), bottom: Math.max(a.bottom, b.bottom), left: a.left, width: Math.max(0, b.right - a.left) };
  } catch {
    return RECT_NUL;
  }
}

function ancreCurseur(editor) {
  const rect = () => {
    try {
      const c = editor.view.coordsAtPos(editor.state.selection.from);
      return { top: c.top, bottom: c.bottom, left: c.left, right: c.left, width: 0, height: c.bottom - c.top };
    } catch {
      return { top: 0, bottom: 0, left: 0, right: 0, width: 0, height: 0 };
    }
  };
  return { getBoundingClientRect: rect, contains: () => false };
}

function memeEtat(a, b) {
  return a.mots === b.mots && a.ia === b.ia && a.blocs === b.blocs;
}

function memeSlash(a, b) {
  if (a === b) return true;
  if (!a || !b) return false;
  return a.from === b.from && a.to === b.to && a.requete === b.requete && a.index === b.index
    && a.rect.top === b.rect.top && a.rect.left === b.rect.left;
}

function memeMention(a, b) {
  if (a === b) return true;
  if (!a || !b) return false;
  return a.from === b.from && a.to === b.to && a.requete === b.requete && a.index === b.index
    && a.rect.top === b.rect.top && a.rect.left === b.rect.left;
}

function tableDe(editor) {
  try {
    const { node } = editor.view.domAtPos(editor.state.selection.from);
    const el = node.nodeType === 1 ? node : node.parentElement;
    return el && el.closest ? el.closest('table') : null;
  } catch {
    return null;
  }
}

function imageDe(editor) {
  try {
    const { selection } = editor.state;
    if (!selection.node || selection.node.type.name !== 'image') return null;
    const el = editor.view.nodeDOM(selection.from);
    return el && el.nodeType === 1 ? el : null;
  } catch {
    return null;
  }
}

function portesEntree(e) {
  const types = e.dataTransfer && e.dataTransfer.types;
  return Boolean(types) && Array.prototype.includes.call(types, TYPE_ENTREE);
}

const NO_BLOCKS = [];

export default function SectionEditeur({
  cle, caseId = null, doc, awareness, editable, libelle, consigne, ouvert, onOuvert, onEtat, onEditor, onFocusSection, onMessage, onLien, onCarnet, onNote, onBloc, onDepot, decalageFigures = 0, decalageTableaux = 0, decalageNotes = 0, titresNumerotes = false, confianceModele = null, onRestrict, audiences = null, onSectionAudiences, custom = null, starter = '', templateTitle, onTemplateTitle, blocks = NO_BLOCKS,
}) {
  const { t } = useTranslation();
  const k = (c, o) => t(`casedetail.redaction.editeur.${c}`, o);
  const id = useId();
  const titreId = `${id}-titre`;
  const zoneId = `${id}-zone`;
  const consigneId = `${id}-consigne`;
  const listeId = `${id}-slash`;
  const mentionListeId = `${id}-mention`;
  const [etat, setEtat] = useState({ mots: 0, ia: 0, blocs: 0 });
  const [cible, setCible] = useState(null);
  const [bulle, setBulle] = useState(null);
  const [slash, setSlash] = useState(null);
  const [mention, setMention] = useState(null);
  const [filtreMention, setFiltreMention] = useState('tous');
  const [fiche, setFiche] = useState(null);
  const [ficheInd, setFicheInd] = useState(null);
  const [ficheLien, setFicheLien] = useState(null);
  const [selecteur, setSelecteur] = useState(null);
  const [etatLiens, setEtatLiens] = useState({ erreur: null, chargement: false, n: 0 });
  const [tableEl, setTableEl] = useState(null);
  const [imageEl, setImageEl] = useState(null);
  const [depot, setDepot] = useState(false);
  const minuteurSurvol = useRef(null);
  const minuteurMasque = useRef(null);
  const barreIa = useRef(null);
  const zoneBulle = useRef(null);
  const zoneTable = useRef(null);
  const zoneImage = useRef(null);
  const bulleFermee = useRef(null);
  const bulleVisible = useRef(false);
  const rappels = useRef({});
  const decalages = useRef({ figures: 0, tableaux: 0, notes: 0, titres: false });
  decalages.current = { figures: decalageFigures, tableaux: decalageTableaux, notes: decalageNotes, titres: titresNumerotes };
  const recherche = useRechercheMentions({ caseId, requete: mention ? mention.requete : '', filtre: filtreMention, actif: Boolean(mention) && Boolean(editable) });
  const itemsMention = recherche.statut === 'ok' ? recherche.items : [];
  const km = (c) => t(`mentions.${c}`);
  const confiance = useConfianceNeutralisation({ modele: confianceModele });
  const revue = useRevue({ caseId });
  const blocsPermis = Boolean(caseId) && Boolean(onBloc) && !revue.estRelecteur;
  const commandes = [
    ...COMMANDES.filter((c) => !c.bloc || blocsPermis).map((c) => ({ ...c, libelle: k(c.cle) })),
    ...(revue.estRelecteur ? [] : [null, ...blocks]).map((block) => ({
      id: block ? `callout-${block.id}` : 'callout',
      libelle: block ? block.title || t('casedetail.redaction.callout.untitled') : t('casedetail.redaction.callout.empty'),
      mots: ['callout', 'bloc', 'block', 'cadre'],
      agir: (instance, plage) => {
        instance.chain().focus().deleteRange(plage).run();
        instance.commands.insertCallout(block || {});
      },
    })),
  ];
  rappels.current = {
    onFocusSection, onLien, onCarnet, onNote, onBloc, awareness, commandes, onEtat, libelleRepere: libelleRepere(k),
    itemsMention, suite: recherche.suite, caseId, onMessage, onRestrict, confiance, suggestionActive: revue.estRelecteur, utilisateurRevue: revue.utilisateurId, etiquetteException: km('ind_etiquette_exception'),
    etiquettesLiens: { rev: t('liens.statut_a_reverifier'), inconnue: t('liens.statut_inconnu'), sources: (n) => t('liens.appel_sources', { count: n }) },
    etiquettes: { modifiee: km('statut_modifiee'), supprimee: km('statut_supprimee'), introuvable: km('statut_introuvable'), hors_dossier: km('statut_hors_dossier') },
  };
  bulleVisible.current = Boolean(bulle);

  const extensions = useMemo(() => {
    const liste = extensionsRapport({
      fragment: FRAGMENT(cle), doc, awareness, renderCaret: creerCurseur, placeholder: consigne, libelleRepere: (nature, confiance) => rappels.current.libelleRepere(nature, confiance), libelleSautPage: k('saut_page'), libelleTableau: k('table_libelle'), libelleFigure: k('image_libelle'), vueImage: rendreVueImage(), vueBloc: rendreVueBloc(), vueAnalyse: rendreVueAnalyse(), blocModifiable: () => rappels.current.suggestionActive !== true, caseId,
      decalageFigures: () => decalages.current.figures, decalageTableaux: () => decalages.current.tableaux,
      libelleNote: k('note_libelle'), decalageNotes: () => decalages.current.notes,
      surNote: (info) => { if (rappels.current.onNote) rappels.current.onNote(info); },
      titresNumerotes: () => decalages.current.titres,
      callout: {
        context: () => ({ reviewer: rappels.current.suggestionActive === true }),
        texts: () => {
          const text = (name) => t(`casedetail.redaction.callout.${name}`);
          return {
            title: text('title'), untitled: text('untitled'), customize: text('customize'), close: text('close'), unwrap: text('unwrap'), delete: text('delete'),
            reviewer: t('casedetail.redaction.restriction.notice.reviewer'), unavailable: t('casedetail.redaction.restriction.notice.unavailable'),
            tones: Object.fromEntries(TONES.map((tone) => [tone, text(`tone_${tone}`)])),
          };
        },
      },
      restrictedPassage: {
        context: () => ({ reviewer: rappels.current.suggestionActive === true, userId: rappels.current.utilisateurRevue }),
        notify: (code) => { if (rappels.current.onMessage) rappels.current.onMessage({ texte: t(`casedetail.redaction.restriction.notice.${code}`) }); },
        openDialog: (info) => { if (rappels.current.onRestrict) rappels.current.onRestrict(info); },
        texts: (attrs, reason) => ({
          label: t('casedetail.redaction.restriction.passage_label', { list: restrictionLabel(t, attrs) }),
          edit: t('casedetail.redaction.restriction.edit'),
          lift: t('casedetail.redaction.restriction.lift'),
          reason: reason ? t(`casedetail.redaction.restriction.notice.${reason}`) : '',
        }),
      },
    }).map((e) => (e.name === 'collaborationCaret' ? e.configure({ selectionRender: creerSelection }) : e));
    liste.push(ExtensionRelecture);
    liste.push(ExtensionSuggestion.configure({
      actif: () => rappels.current.suggestionActive === true,
      auteur: () => rappels.current.utilisateurRevue,
      surRefus: (raison) => {
        const { onMessage: signaler } = rappels.current;
        if (signaler) signaler({ texte: t(`casedetail.redaction.editeur.suggestion_refus_${raison}`) });
      },
    }));
    liste.push(ExtensionIndicateurs.configure({
      confiance: () => rappels.current.confiance,
      etiquette: () => rappels.current.etiquetteException,
      surClic: (info) => { setFiche(null); setFicheInd(info); },
    }));
    liste.push(CommandeSlash.configure({
      obtenir: (requete) => filtrerCommandes(rappels.current.commandes, requete),
      onEtat: (etatSlash) => setSlash((precedent) => (memeSlash(precedent, etatSlash) ? precedent : etatSlash)),
      executer: (commande, plage, instance) => {
        commande.agir(instance, plage, { onCarnet: rappels.current.onCarnet, onLien: rappels.current.onLien, onBloc: rappels.current.onBloc, onRestrict: () => rappels.current.onRestrict && rappels.current.onRestrict({ editor: instance, anchor: ancreCurseur(instance) }), onNote: () => rappels.current.onNote && rappels.current.onNote({ editor: instance, ancre: ancreCurseur(instance), texte: null }) });
      },
    }));
    if (caseId) {
      liste.push(CommandeMention.configure({
        obtenir: () => rappels.current.itemsMention,
        onEtat: (etatMention) => setMention((precedent) => (memeMention(precedent, etatMention) ? precedent : etatMention)),
        executer: (item, plage, instance) => { insererMention(instance, plage, item); },
        onTab: (sens) => setFiltreMention((f) => FILTRES[(FILTRES.indexOf(f) + sens + FILTRES.length) % FILTRES.length]),
        onFin: () => { rappels.current.suite(); },
      }));
    }
    if (caseId) {
      liste.push(CollageImage.configure({
        caseId,
        surErreur: (erreur) => {
          const { onMessage: signaler } = rappels.current;
          if (signaler) signaler({ texte: t(`casedetail.redaction.editeur.image_err_${erreur.code}`) });
        },
        surMessage: ({ envoi, insere }) => {
          const { onMessage: signaler } = rappels.current;
          if (!signaler) return;
          if (envoi) signaler({ texte: t('casedetail.redaction.editeur.image_envoi') });
          else if (insere) signaler({ texte: t('casedetail.redaction.editeur.image_inseree') });
        },
      }));
    }
    liste.push(ResolutionMentions.configure({
      caseId: () => rappels.current.caseId,
      resoudre: async (mentions) => {
        const reponse = await reportsAPI.resoudreMentions(rappels.current.caseId, mentions);
        return reponse.data;
      },
      etiquettes: () => rappels.current.etiquettes,
      onClic: (info) => {
        const lien = lienMention(info.caseId, info.attrs);
        if (info.ouvrirLien && lien && !(info.resolution && info.resolution.statut === 'hors_dossier')) {
          window.open(lien, '_blank', 'noopener,noreferrer');
          return;
        }
        setFicheInd(null);
        setFiche(info);
      },
    }));
    if (caseId) {
      liste.push(ResolutionLiens.configure({
        caseId: () => rappels.current.caseId,
        resoudre: async (refs) => {
          const reponse = await reportsAPI.resoudreSources(rappels.current.caseId, refs);
          return reponse.data;
        },
        etiquettes: () => rappels.current.etiquettesLiens,
        surEtat: (e) => setEtatLiens(e),
        onClic: (info) => { setFicheInd(null); setFiche(null); setFicheLien(info); },
      }));
    }
    return liste;
  }, [cle, doc, awareness, consigne, caseId]);

  const editor = useEditor({
    extensions,
    editable,
    editorProps: {
      attributes: {
        'aria-labelledby': titreId,
        'aria-describedby': consigneId,
        'aria-multiline': 'true',
        'data-section': cle,
        tabindex: '0',
      },
      handleDrop: (view, event) => portesEntree(event),
      handleKeyDown: (view, event) => {
        if (event.key === 'Escape' && bulleVisible.current) {
          const { from, to } = view.state.selection;
          bulleFermee.current = `${from}:${to}`;
          setBulle(null);
          return true;
        }
        const mod = event.ctrlKey || event.metaKey;
        if (mod && !event.altKey && !event.shiftKey && typeof event.key === 'string' && event.key.toLowerCase() === 'k') {
          event.preventDefault();
          if (rappels.current.onLien) rappels.current.onLien(null);
          return true;
        }
        return false;
      },
    },
    onFocus: () => {
      const { awareness: aw, onFocusSection: surFocus } = rappels.current;
      if (aw) aw.setLocalStateField('section', cle);
      if (surFocus) surFocus(cle);
    },
  }, [extensions]);

  useEffect(() => {
    if (!editor || !ficheLien) return undefined;
    const pos = ficheLien.pos;
    const synchroniser = () => {
      if (editor.isDestroyed) return;
      const plage = liensSur(editor.state, pos);
      if (!plage) {
        setFicheLien(null);
        return;
      }
      setFicheLien((courante) => (courante && cleRefs(courante.refs) === cleRefs(plage.refs) && courante.from === plage.from && courante.to === plage.to
        ? courante
        : { ...courante, refs: plage.refs, from: plage.from, to: plage.to }));
    };
    editor.on('transaction', synchroniser);
    return () => { editor.off('transaction', synchroniser); };
  }, [editor, ficheLien === null, ficheLien && ficheLien.pos]);

  useEffect(() => {
    rafraichirIndicateurs(editor);
  }, [editor, confiance]);

  useEffect(() => {
    if (!editor) return undefined;
    onEditor(cle, editor);
    return () => onEditor(cle, null);
  }, [editor, cle, onEditor]);

  useEffect(() => {
    rafraichirNumerotation(editor);
  }, [editor, decalageFigures, decalageTableaux, decalageNotes, titresNumerotes]);

  useEffect(() => {
    if (!editor || editor.isDestroyed) return;
    editor.setEditable(Boolean(editable));
    editor.view.dom.setAttribute('aria-readonly', editable ? 'false' : 'true');
  }, [editor, editable]);

  useEffect(() => {
    refreshPassages(editor);
  }, [editor, editable, revue.estRelecteur]);

  useEffect(() => {
    if (!editor || editor.isDestroyed) return;
    const dom = editor.view.dom;
    const items = slash ? filtrerCommandes(commandes, slash.requete) : [];
    if (mention && editable) {
      dom.setAttribute('aria-controls', mentionListeId);
      if (itemsMention.length) dom.setAttribute('aria-activedescendant', idOptionMention(mentionListeId, Math.min(mention.index, itemsMention.length - 1)));
      else dom.removeAttribute('aria-activedescendant');
    } else if (slash) {
      dom.setAttribute('aria-controls', listeId);
      if (items.length) dom.setAttribute('aria-activedescendant', idOption(listeId, Math.min(slash.index, items.length - 1)));
      else dom.removeAttribute('aria-activedescendant');
    } else {
      dom.removeAttribute('aria-controls');
      dom.removeAttribute('aria-activedescendant');
    }
  });

  useEffect(() => { onEtat(cle, etat); }, [cle, etat, onEtat]);

  useEffect(() => {
    if (!editor) return undefined;
    const maj = () => {
      if (editor.isDestroyed) return;
      const suivant = etatSection(editor);
      setEtat((precedent) => (memeEtat(precedent, suivant) ? precedent : suivant));
    };
    maj();
    editor.on('transaction', maj);
    return () => { editor.off('transaction', maj); };
  }, [editor]);

  useEffect(() => () => {
    clearTimeout(minuteurSurvol.current);
    clearTimeout(minuteurMasque.current);
  }, []);

  const montrer = useCallback((plages, rect, origine) => {
    clearTimeout(minuteurMasque.current);
    setCible({ plages, rect, origine });
  }, []);

  const planifierMasque = useCallback(() => {
    clearTimeout(minuteurSurvol.current);
    clearTimeout(minuteurMasque.current);
    minuteurMasque.current = setTimeout(() => {
      setCible((c) => (c && c.origine === 'survol' ? null : c));
    }, DELAI_MASQUE_MS);
  }, []);

  useEffect(() => {
    if (!editor) return undefined;
    const dansBarres = (el) => Boolean(el) && ([barreIa, zoneBulle, zoneTable, zoneImage].some((r) => r.current && r.current.contains(el)) || Boolean(el.closest && el.closest('.fl-redac-menu, .fl-redac-surlignage')));
    const majTable = () => {
      if (editor.isDestroyed) return;
      if (editable && !editor.isFocused) return;
      const table = editable && editor.isActive('table') ? tableDe(editor) : null;
      setTableEl((precedent) => (precedent === table ? precedent : table));
      const image = editable ? imageDe(editor) : null;
      setImageEl((precedent) => (precedent === image ? precedent : image));
    };
    const suivre = () => {
      if (editor.isDestroyed) return;
      majTable();
      if (!editable || !editor.isFocused) {
        setCible((c) => (c && c.origine === 'selection' ? null : c));
        if (!dansBarres(document.activeElement)) setBulle(null);
        return;
      }
      const { selection } = editor.state;
      const { from, to, empty } = selection;
      if (empty) {
        setBulle(null);
        bulleFermee.current = null;
        const plages = plagesIa(editor, from, to);
        if (plages.length) montrer(plages, rectDe(editor, plages[0].from, plages[plages.length - 1].to), 'selection');
        else setCible((c) => (c && c.origine === 'selection' ? null : c));
        return;
      }
      setCible((c) => (c && c.origine === 'selection' ? null : c));
      const marque = `${from}:${to}`;
      if (bulleFermee.current && bulleFermee.current !== marque) bulleFermee.current = null;
      const eligible = !selection.node && !selection.$anchorCell && !editor.isActive('codeBlock');
      if (!eligible || bulleFermee.current === marque) setBulle(null);
      else setBulle({ rect: rectDe(editor, from, to) });
    };
    const surBlur = ({ event }) => {
      const vers = event && event.relatedTarget;
      if (dansBarres(vers)) return;
      setCible((c) => (c && c.origine === 'selection' ? null : c));
      setBulle(null);
      setTableEl(null);
      setImageEl(null);
    };
    editor.on('selectionUpdate', suivre);
    editor.on('transaction', majTable);
    editor.on('focus', suivre);
    editor.on('blur', surBlur);
    return () => {
      editor.off('selectionUpdate', suivre);
      editor.off('transaction', majTable);
      editor.off('focus', suivre);
      editor.off('blur', surBlur);
    };
  }, [editor, editable, montrer]);

  useEffect(() => {
    if (!editable) {
      setCible(null);
      setBulle(null);
      setTableEl(null);
      setImageEl(null);
      setSlash(null);
      setMention(null);
      setSelecteur(null);
    }
  }, [editable]);

  const surSurvol = (e) => {
    if (!editable || !editor || editor.isDestroyed) return;
    const passage = e.target.closest ? e.target.closest('.fl-ia-non-validee') : null;
    if (!passage || !editor.state.selection.empty) return;
    clearTimeout(minuteurSurvol.current);
    minuteurSurvol.current = setTimeout(() => {
      if (!passage.isConnected || editor.isDestroyed) return;
      const pos = editor.view.posAtDOM(passage, 0);
      const plages = plagesIa(editor, pos, pos);
      if (plages.length) montrer(plages, passage.getBoundingClientRect(), 'survol');
    }, DELAI_SURVOL_MS);
  };

  const surSortie = (e) => {
    if (e.target.closest && e.target.closest('.fl-ia-non-validee')) planifierMasque();
  };

  const valider = () => {
    if (!cible) return;
    validerPlages(editor, cible.plages);
    setCible(null);
    onMessage({ texte: k('ia_valide') });
  };

  const retirer = () => {
    if (!cible) return;
    const annuler = retirerPlages(editor, cible.plages);
    setCible(null);
    onMessage({
      texte: k('ia_retire'),
      annuler: () => {
        annuler();
        onMessage({ texte: k('ia_retabli') });
      },
    });
  };

  const toutValider = () => {
    validerIa(editor, { toutLaSection: true });
    setCible(null);
    onMessage({ texte: k('ia_section_validee', { section: libelle }) });
  };

  const validerSelection = () => {
    const { from, to } = editor.state.selection;
    validerPlages(editor, plagesIa(editor, from, to));
    onMessage({ texte: k('ia_valide') });
  };

  const fermerBulle = (rendre) => {
    const { from, to } = editor.state.selection;
    bulleFermee.current = `${from}:${to}`;
    setBulle(null);
    if (rendre) editor.view.focus();
  };

  const fermerTable = () => { editor.view.focus(); };

  const fermerImage = () => { editor.view.focus(); };

  const sortieFocusBulle = (e) => {
    const vers = e.relatedTarget;
    if (vers && (e.currentTarget.contains(vers) || editor.view.dom.contains(vers))) return;
    setBulle(null);
  };

  const sortieFocusTable = (e) => {
    const vers = e.relatedTarget;
    if (vers && (e.currentTarget.contains(vers) || editor.view.dom.contains(vers) || (vers.closest && vers.closest('.fl-redac-menu, .fl-redac-surlignage')))) return;
    setTableEl(null);
  };

  const sortieFocusImage = (e) => {
    const vers = e.relatedTarget;
    if (vers && (e.currentTarget.contains(vers) || editor.view.dom.contains(vers) || (vers.closest && vers.closest('.fl-redac-dialogue')))) return;
    setImageEl(null);
  };

  const choixSlash = (commande) => {
    if (!slash) return;
    commande.agir(editor, { from: slash.from, to: slash.to }, { onCarnet, onLien, onBloc, onRestrict: () => onRestrict && onRestrict({ editor, anchor: ancreCurseur(editor) }), onNote: () => onNote && onNote({ editor, ancre: ancreCurseur(editor), texte: null }) });
  };

  const fermerFiche = useCallback(() => { setFiche(null); }, []);
  const fermerFicheInd = useCallback(() => { setFicheInd(null); }, []);
  const fermerFicheLien = useCallback(() => { setFicheLien(null); }, []);
  const fermerSelecteur = useCallback(() => { setSelecteur(null); }, []);

  const lireLien = useCallback((r) => {
    const stockage = editor && !editor.isDestroyed ? editor.storage.resolutionLiens : null;
    return stockage ? stockage.lire(r) : null;
  }, [editor]);

  const plageFiche = () => (ficheLien ? liensSur(editor.state, ficheLien.pos) : null);

  const verifierLien = (r, courante) => {
    const ok = marquerVerifie(editor, plageFiche(), r, courante);
    onMessage({ texte: ok ? t('liens.msg_verifie') : t('liens.msg_refuse') });
  };

  const retirerRefLien = (r) => {
    const ok = retirerRef(editor, plageFiche(), r);
    onMessage({ texte: ok ? t('liens.msg_source_retiree') : t('liens.msg_refuse') });
  };

  const retirerLien = () => {
    const ok = retirerSource(editor, plageFiche());
    setFicheLien(null);
    onMessage({ texte: ok ? t('liens.msg_retiree') : t('liens.msg_refuse') });
  };

  const ajouterLien = () => {
    const plage = plageFiche();
    if (!plage) return;
    setSelecteur({ mode: 'ajouter', from: plage.from, to: plage.to, texte: null, existantes: plage.refs, rect: ficheLien.rect });
    setFicheLien(null);
  };

  const ouvrirSelecteur = () => {
    const { from, to } = editor.state.selection;
    if (!(from < to)) return;
    const plage = liensSur(editor.state, from);
    const dedans = plage && plage.from <= from && to <= plage.to;
    setBulle(null);
    setFicheLien(null);
    setSelecteur({
      mode: dedans ? 'ajouter' : 'poser',
      from: dedans ? plage.from : from,
      to: dedans ? plage.to : to,
      texte: editor.state.doc.textBetween(from, to, '\n', '\n'),
      existantes: dedans ? plage.refs : [],
      rect: rectDe(editor, from, to),
    });
  };

  const relierSelecteur = (refs) => {
    const courant = selecteur;
    setSelecteur(null);
    if (!courant || editor.isDestroyed) return;
    let ok = false;
    let limite = false;
    if (courant.mode === 'poser') {
      ok = editor.state.doc.textBetween(courant.from, courant.to, '\n', '\n') === courant.texte && poserSource(editor, courant.from, courant.to, refs);
    } else {
      const plage = liensSur(editor.state, courant.from + 1);
      ok = Boolean(plage) && ajouterRefs(editor, plage, refs);
      if (!ok && plage && new Set([...plage.refs, ...refs].map((r) => `${r.t}\u0000${r.id}`)).size > REFS_MAX) limite = true;
    }
    editor.view.focus();
    onMessage({ texte: ok ? t('liens.msg_ajoutee') : t(limite ? 'liens.msg_max' : 'liens.msg_refuse') });
  };

  const poserExceptionFiche = (valeur, raison) => {
    if (!ficheInd) return false;
    const ok = poserException(editor, ficheInd.from, ficheInd.to, valeur, raison);
    rafraichirIndicateurs(editor);
    return ok;
  };

  const retirerExceptionFiche = () => {
    if (!ficheInd) return false;
    const ok = retirerException(editor, ficheInd.from, ficheInd.to);
    rafraichirIndicateurs(editor);
    return ok;
  };

  const choixMention = (item) => {
    if (!mention) return;
    insererMention(editor, { from: mention.from, to: mention.to }, item);
  };

  const remplacerMention = (info) => {
    setFiche(null);
    remplacerParArobase(editor, info.pos);
  };

  const survolerDepot = (e) => {
    if (!editable || !portesEntree(e)) return;
    e.preventDefault();
    if (e.dataTransfer) e.dataTransfer.dropEffect = 'copy';
    setDepot(true);
  };

  const quitterDepot = (e) => {
    if (e.relatedTarget && e.currentTarget.contains(e.relatedTarget)) return;
    setDepot(false);
  };

  const deposer = (e) => {
    if (!editable || !portesEntree(e)) return;
    e.preventDefault();
    setDepot(false);
    const entree = lireEntreeDeposee(e.dataTransfer);
    if (entree) onDepot(cle, entree);
  };

  const mots = libelleEtat(k, etat);
  const itemsSlash = slash ? filtrerCommandes(commandes, slash.requete) : [];

  return (
    <section
      className="fl-redac-section"
      data-section-bloc={cle}
      data-depot={depot ? 'true' : undefined}
      aria-labelledby={titreId}
      onDragEnter={survolerDepot}
      onDragOver={survolerDepot}
      onDragLeave={quitterDepot}
      onDrop={deposer}
    >
      <div className="fl-redac-section-tete">
        <h3 className="fl-redac-section-titre" id={titreId}>
          <button
            type="button"
            className="fl-redac-section-bascule"
            aria-expanded={ouvert ? 'true' : 'false'}
            aria-controls={zoneId}
            onClick={() => onOuvert(cle, !ouvert)}
          >
            <ChevronDown size={16} aria-hidden="true" className={ouvert ? 'fl-redac-chevron' : 'fl-redac-chevron fl-redac-chevron-ferme'} />
            {custom ? <span className="sr-only">{libelle}</span> : libelle}
          </button>
          {custom && <SectionTitleField title={libelle} custom={custom} />}
        </h3>
        {onSectionAudiences && (
          <button
            type="button"
            className="fl-redac-action fl-restriction-section"
            data-section-audiences={cle}
            aria-haspopup="dialog"
            aria-label={t('casedetail.redaction.restriction.section_button', { section: libelle, list: restrictionLabel(t, { audiences }) })}
            aria-disabled={!editable || revue.estRelecteur ? 'true' : 'false'}
            title={revue.estRelecteur ? t('casedetail.redaction.restriction.notice.reviewer') : !editable ? t('casedetail.redaction.restriction.notice.unavailable') : undefined}
            onClick={(e) => onSectionAudiences({ key: cle, title: libelle, anchor: e.currentTarget, editable })}
          >
            {restrictionLabel(t, { audiences })}
          </button>
        )}
        <span className="fl-redac-section-etat" data-etat-section={cle}>
          <span>{mots}</span>
          {etat.ia > 0 && <span className="fl-redac-etat-ia">{k('ia_a_verifier', { n: etat.ia })}</span>}
        </span>
        {custom && custom.editable && <CustomSectionControls custom={custom} title={libelle} />}
        {etat.ia > 0 && editable && (
          <button type="button" className="fl-redac-action" onClick={toutValider}>{k('tout_valider')}</button>
        )}
      </div>
      <div className="fl-redac-section-corps" id={zoneId} hidden={!ouvert} onMouseOver={surSurvol} onMouseOut={surSortie}>
        <span className="sr-only" id={consigneId}>{consigne}</span>
        {templateTitle && (
          <p className="fl-section-starter" data-template-title>
            {t('casedetail.redaction.sections.template_title', { title: templateTitle })}
            {' '}
            <button type="button" className="fl-redac-action" onClick={onTemplateTitle}>{t('casedetail.redaction.sections.use_template_title')}</button>
          </p>
        )}
        {starter && editable && sectionSansContenu(etat) && (
          <div className="fl-section-starter" data-starter>
            <p>{starter}</p>
            <button type="button" className="fl-redac-action" onClick={() => insererDansSection(doc, cle, starter)}>{t('casedetail.redaction.sections.use_starter')}</button>
          </div>
        )}
        {doc && editor && <EditorContent editor={editor} />}
        {cible && editable && (
          <div ref={barreIa}>
            <PassageIa rect={cible.rect} onValider={valider} onRetirer={retirer} onEntrer={() => clearTimeout(minuteurMasque.current)} onSortir={planifierMasque} />
          </div>
        )}
        {bulle && editable && editor && (
          <div ref={zoneBulle} onBlur={sortieFocusBulle}>
            <BulleSelection editor={editor} rect={bulle.rect} onValider={validerSelection} onLien={onLien} onSource={caseId ? ouvrirSelecteur : undefined} onFermer={fermerBulle} onRestrict={onRestrict ? (anchor) => onRestrict({ editor, anchor }) : null} restrictReason={revue.estRelecteur ? t('casedetail.redaction.restriction.notice.reviewer') : ''} />
          </div>
        )}
        {tableEl && editable && editor && (
          <div ref={zoneTable} onBlur={sortieFocusTable}>
            <BarreTableau editor={editor} table={tableEl} onFermer={fermerTable} />
          </div>
        )}
        {imageEl && editable && editor && (
          <div ref={zoneImage} onBlur={sortieFocusImage}>
            <BarreImage editor={editor} image={imageEl} onFermer={fermerImage} />
          </div>
        )}
        {slash && editable && (
          <MenuSlash id={listeId} items={itemsSlash} index={slash.index} rect={slash.rect} onChoisir={choixSlash} />
        )}
        {mention && editable && caseId && (
          <MenuMention
            id={mentionListeId}
            statut={recherche.statut}
            items={itemsMention}
            index={Math.min(mention.index, Math.max(0, itemsMention.length - 1))}
            rect={mention.rect}
            requete={mention.requete}
            filtre={filtreMention}
            partiel={recherche.partiel}
            indisponible={recherche.indisponible}
            peutSuite={recherche.peutSuite}
            onFiltre={setFiltreMention}
            onChoisir={choixMention}
            onSuite={recherche.suite}
          />
        )}
        {ficheInd && editor && (
          <FicheIndicateur
            fiche={ficheInd}
            caseId={caseId}
            editable={Boolean(editable)}
            onFermer={fermerFicheInd}
            onPoser={poserExceptionFiche}
            onRetirer={retirerExceptionFiche}
            onMessage={onMessage}
          />
        )}
        {ficheLien && editor && (
          <FicheLien
            fiche={ficheLien}
            caseId={caseId}
            editable={Boolean(editable)}
            lire={lireLien}
            etat={etatLiens}
            onFermer={fermerFicheLien}
            onMarquerVerifie={verifierLien}
            onAjouter={ajouterLien}
            onRetirerLien={retirerLien}
            onRetirerRef={retirerRefLien}
          />
        )}
        {selecteur && editable && editor && caseId && (
          <SelecteurSource
            caseId={caseId}
            rect={selecteur.rect}
            existantes={selecteur.existantes}
            onRelier={relierSelecteur}
            onFermer={fermerSelecteur}
          />
        )}
        {fiche && (
          <FicheMention
            fiche={fiche}
            peutRemplacer={Boolean(editable)}
            onFermer={fermerFiche}
            onRemplacer={remplacerMention}
          />
        )}
      </div>
    </section>
  );
}
