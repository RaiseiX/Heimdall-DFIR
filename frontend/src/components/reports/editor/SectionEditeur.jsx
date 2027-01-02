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
import useSourceLinks from './useSourceLinks';
import useFloatingBars from './useFloatingBars';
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
  const [slash, setSlash] = useState(null);
  const [mention, setMention] = useState(null);
  const [filtreMention, setFiltreMention] = useState('tous');
  const [fiche, setFiche] = useState(null);
  const [ficheInd, setFicheInd] = useState(null);
  const [depot, setDepot] = useState(false);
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
        surEtat: (e) => rappels.current.sourceLinks.setLinkState(e),
        onClic: (info) => { setFicheInd(null); setFiche(null); rappels.current.sourceLinks.openCard(info); },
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
        if (event.key === 'Escape' && rappels.current.floatingBars.dismissOnEscape(view)) return true;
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

  const floatingBars = useFloatingBars({ editor, editable });
  const sourceLinks = useSourceLinks({ editor, editable, onMessage });
  rappels.current.floatingBars = floatingBars;
  rappels.current.sourceLinks = sourceLinks;
  const { cible, bulle, tableEl, imageEl } = floatingBars;
  const { ficheLien, selecteur } = sourceLinks;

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

  useEffect(() => {
    if (!editable) {
      setSlash(null);
      setMention(null);
    }
  }, [editable]);

  const valider = () => {
    if (!cible) return;
    validerPlages(editor, cible.plages);
    floatingBars.hidePassage();
    onMessage({ texte: k('ia_valide') });
  };

  const retirer = () => {
    if (!cible) return;
    const annuler = retirerPlages(editor, cible.plages);
    floatingBars.hidePassage();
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
    floatingBars.hidePassage();
    onMessage({ texte: k('ia_section_validee', { section: libelle }) });
  };

  const validerSelection = () => {
    const { from, to } = editor.state.selection;
    validerPlages(editor, plagesIa(editor, from, to));
    onMessage({ texte: k('ia_valide') });
  };

  const focusEditor = () => { editor.view.focus(); };

  const openSourcePicker = () => {
    if (sourceLinks.ouvrirSelecteur()) floatingBars.hideSelectionBar();
  };

  const choixSlash = (commande) => {
    if (!slash) return;
    commande.agir(editor, { from: slash.from, to: slash.to }, { onCarnet, onLien, onBloc, onRestrict: () => onRestrict && onRestrict({ editor, anchor: ancreCurseur(editor) }), onNote: () => onNote && onNote({ editor, ancre: ancreCurseur(editor), texte: null }) });
  };

  const fermerFiche = useCallback(() => { setFiche(null); }, []);
  const fermerFicheInd = useCallback(() => { setFicheInd(null); }, []);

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
      <div className="fl-redac-section-corps" id={zoneId} hidden={!ouvert} onMouseOver={floatingBars.surSurvol} onMouseOut={floatingBars.surSortie}>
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
          <div ref={floatingBars.barreIa}>
            <PassageIa rect={cible.rect} onValider={valider} onRetirer={retirer} onEntrer={floatingBars.keepPassage} onSortir={floatingBars.planifierMasque} />
          </div>
        )}
        {bulle && editable && editor && (
          <div ref={floatingBars.zoneBulle} onBlur={floatingBars.sortieFocusBulle}>
            <BulleSelection editor={editor} rect={bulle.rect} onValider={validerSelection} onLien={onLien} onSource={caseId ? openSourcePicker : undefined} onFermer={floatingBars.fermerBulle} onRestrict={onRestrict ? (anchor) => onRestrict({ editor, anchor }) : null} restrictReason={revue.estRelecteur ? t('casedetail.redaction.restriction.notice.reviewer') : ''} />
          </div>
        )}
        {tableEl && editable && editor && (
          <div ref={floatingBars.zoneTable} onBlur={floatingBars.sortieFocusTable}>
            <BarreTableau editor={editor} table={tableEl} onFermer={focusEditor} />
          </div>
        )}
        {imageEl && editable && editor && (
          <div ref={floatingBars.zoneImage} onBlur={floatingBars.sortieFocusImage}>
            <BarreImage editor={editor} image={imageEl} onFermer={focusEditor} />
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
            lire={sourceLinks.lireLien}
            etat={sourceLinks.etatLiens}
            onFermer={sourceLinks.fermerFicheLien}
            onMarquerVerifie={sourceLinks.verifierLien}
            onAjouter={sourceLinks.ajouterLien}
            onRetirerLien={sourceLinks.retirerLien}
            onRetirerRef={sourceLinks.retirerRefLien}
          />
        )}
        {selecteur && editable && editor && caseId && (
          <SelecteurSource
            caseId={caseId}
            rect={selecteur.rect}
            existantes={selecteur.existantes}
            onRelier={sourceLinks.relierSelecteur}
            onFermer={sourceLinks.fermerSelecteur}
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
