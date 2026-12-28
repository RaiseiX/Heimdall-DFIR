import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { createPortal, flushSync } from 'react-dom';
import { useTranslation } from 'react-i18next';
import { SECTIONS_EDITEUR } from './editor/sections';
import { FRAGMENT } from './collab/richTextSchema';
import { compteursDocument } from './collab/compteursDocument';
import { noteDeSelection } from './collab/noteBasPage';
import useMiseEnPage from './editor/useMiseEnPage';
import FenetreNote from './editor/FenetreNote';
import SectionEditeur from './editor/SectionEditeur';
import BarreOutils from './editor/BarreOutils';
import BarrePresence, { lireAutres } from './editor/BarrePresence';
import DialogueLien from './editor/DialogueLien';
import PlanRapport from './editor/PlanRapport';
import SelecteurCarnet from './editor/SelecteurCarnet';
import DialogueBloc from './editor/DialogueBloc';
import DialogueMatrice from './editor/DialogueMatrice';
import DialogueReleve from './editor/DialogueReleve';
import RestrictionDialog from './editor/RestrictionDialog';
import useRestrictionMeta from './editor/useRestrictionMeta';
import { liftRestriction, restrictSelection, restrictionState } from './collab/restrictedPassage';
import useRevue from './editor/useRevue';
import { resumeBloc, TYPES_INSERABLES } from './collab/blocSource';
import { TYPES_ANALYSE } from './collab/blocAnalyse';
import { prochainePlageIa, sectionSansContenu } from './editor/etatSection';
import { contenuInsertion, insererDansSection, preparerEntree } from './reportWriting';
import PageSheet from './page/PageSheet';
import MarginsDialog from './page/MarginsDialog';
import usePageMargins from './page/usePageMargins';
import useRulersPreference from './page/useRulersPreference';
import { writingAreaVariables } from './page/pageMargins';
import useStyleModele from './style/useStyleModele';
import useSectionsModele from './style/useSectionsModele';
import EtatModele from './style/EtatModele';
import ReperesPage from './style/ReperesPage';
import { addSection, moveSection, removeSection, renameSection, setTemplateTitle, titleKey, cleanTitle, EXTRA_KEYS, TEMPLATE_KEYS } from './sections/customSections';
import { buildPlan, movableKeys } from './sections/sectionPlan';
import { usePublishTemplateTitles, useSectionLabel } from './sections/sectionTitles';
import InterimPanel from './interim/InterimPanel';
import './sections/sections.css';
import './style/modeleRapport.css';

const DUREE_MESSAGE_MS = 7000;
const ALL_KEYS = [...SECTIONS_EDITEUR, ...EXTRA_KEYS];

export default function ReportSectionsEditor({ caseId = null, doc, etat, awareness = null, obsolete = false, blocage = null, onRetry, peutChoisirModele = false, onEditeurs = null, apiRef = null, interim = null }) {
  const { t } = useTranslation();
  const k = useCallback((cle) => t(`casedetail.redaction.${cle}`), [t]);
  const ke = useCallback((cle, o) => t(`casedetail.redaction.editeur.${cle}`, o), [t]);
  const actif = Boolean(doc) && etat === 'synchro' && !obsolete && !blocage;
  const [editeurs, setEditeurs] = useState({});
  const [courante, setCourante] = useState(SECTIONS_EDITEUR[0]);
  const [lien, setLien] = useState(null);
  const [carnet, setCarnet] = useState(null);
  const [bloc, setBloc] = useState(null);
  const [message, setMessage] = useState(null);
  const [etats, setEtats] = useState({});
  const [ouvertes, setOuvertes] = useState({});
  const [autres, setAutres] = useState(() => lireAutres(awareness));
  const barreRef = useRef(null);
  const racineRef = useRef(null);
  const pageRef = useRef(null);
  const revue = useRevue({ caseId });
  const blocsMasques = revue.estRelecteur;
  const styleModele = useStyleModele(caseId);
  const pageMargins = usePageMargins(doc, styleModele.layout);
  const variables = useMemo(() => (styleModele.variables && styleModele.layout && pageMargins.margins
    ? { ...styleModele.variables, ...writingAreaVariables(styleModele.layout, pageMargins.margins) }
    : styleModele.variables), [styleModele.variables, styleModele.layout, pageMargins.margins]);
  const marginsEditable = actif && !revue.estRelecteur;
  const [rulers, setRulers] = useRulersPreference();
  const [paper, setPaper] = useState(false);
  const [marginsAnchor, setMarginsAnchor] = useState(null);
  const closeMargins = useCallback((restoreFocus) => {
    const trigger = barreRef.current && barreRef.current.querySelector('[data-menu="mise_en_page"]');
    setMarginsAnchor(null);
    if (restoreFocus && trigger) trigger.focus();
  }, []);
  const sectionsModele = useSectionsModele(caseId, styleModele.modele, SECTIONS_EDITEUR);
  const [structure, setStructure] = useState(0);
  const [added, setAdded] = useState(null);
  const plan = useMemo(() => buildPlan(sectionsModele.plan, doc, SECTIONS_EDITEUR), [sectionsModele.plan, doc, structure]);
  const sectionLabel = useSectionLabel();
  usePublishTemplateTitles(sectionsModele.plan);
  const ordreCles = useMemo(() => (plan
    ? [...plan.ordre.filter((entree) => entree.type !== 'fixe').map((entree) => entree.cle), ...plan.autres]
    : SECTIONS_EDITEUR), [plan]);
  const [decalages, setDecalages] = useState({});
  const [note, setNote] = useState(null);
  const miseEnPage = useMiseEnPage(doc);
  const restrictionMeta = useRestrictionMeta(doc, ALL_KEYS);
  const [restriction, setRestriction] = useState(null);
  const minuteurMessage = useRef(null);
  const aFocalise = useRef(false);

  const editeur = editeurs[courante] || null;
  const editeurRef = useRef(null);
  editeurRef.current = editeur;
  const editeursRef = useRef(editeurs);
  editeursRef.current = editeurs;
  const etatsRef = useRef(etats);
  etatsRef.current = etats;
  const courantRef = useRef(courante);
  courantRef.current = courante;

  useEffect(() => {
    if (!doc) {
      setDecalages({});
      return undefined;
    }
    const recalculer = () => {
      const suivants = compteursDocument(doc, ordreCles, { fragment: FRAGMENT });
      setDecalages((precedents) => {
        const memes = ordreCles.every((cle) => precedents[cle]
          && precedents[cle].figures === suivants[cle].figures
          && precedents[cle].tableaux === suivants[cle].tableaux
          && precedents[cle].notes === suivants[cle].notes);
        return memes ? precedents : suivants;
      });
    };
    recalculer();
    doc.on('update', recalculer);
    return () => doc.off('update', recalculer);
  }, [doc, ordreCles]);

  useEffect(() => {
    if (!doc) return undefined;
    let last = '';
    const refresh = () => {
      const next = JSON.stringify(buildPlan(null, doc, SECTIONS_EDITEUR));
      if (next === last) return;
      last = next;
      setStructure((n) => n + 1);
    };
    refresh();
    doc.on('update', refresh);
    return () => doc.off('update', refresh);
  }, [doc]);

  // The title is stored with the text so that it survives a change of template.
  // Only a local edit may do it: a write counts as a contribution in the review.
  useEffect(() => {
    if (!actif || revue.estRelecteur || !plan) return undefined;
    const entries = plan.ordre.filter((e) => e.type !== 'fixe' && !e.kept && TEMPLATE_KEYS.includes(e.cle));
    if (!entries.length) return undefined;
    const meta = doc.getMap('meta');
    const storeTitles = (transaction) => {
      if (!transaction.local) return;
      entries.forEach(({ cle, titre }) => {
        const fragment = doc.getXmlFragment(FRAGMENT(cle));
        if (meta.get(titleKey(cle)) || !transaction.changedParentTypes.has(fragment)) return;
        if (fragment.toString().replace(/<\/?paragraph[^>]*>/g, '').trim()) meta.set(titleKey(cle), cleanTitle(titre));
      });
    };
    doc.on('afterTransaction', storeTitles);
    return () => doc.off('afterTransaction', storeTitles);
  }, [actif, revue.estRelecteur, plan, doc]);

  useEffect(() => {
    if (onEditeurs) onEditeurs(editeurs);
  }, [editeurs, onEditeurs]);

  useEffect(() => {
    setAutres(lireAutres(awareness));
    if (!awareness) return undefined;
    const maj = () => setAutres(lireAutres(awareness));
    awareness.on('update', maj);
    return () => { awareness.off('update', maj); };
  }, [awareness]);

  const presences = useMemo(() => {
    const parSection = {};
    autres.forEach((m) => {
      if (!m.section) return;
      parSection[m.section] = [...(parSection[m.section] || []), m];
    });
    return parSection;
  }, [autres]);

  const majEtat = useCallback((cle, valeur) => {
    setEtats((prec) => {
      const avant = prec[cle];
      if (avant && avant.mots === valeur.mots && avant.ia === valeur.ia && avant.blocs === valeur.blocs) return prec;
      return { ...prec, [cle]: valeur };
    });
  }, []);

  const basculer = useCallback((cle, ouvert) => {
    setOuvertes((prec) => (prec[cle] === ouvert ? prec : { ...prec, [cle]: ouvert }));
  }, []);

  const surFocusSection = useCallback((cle) => {
    aFocalise.current = true;
    setCourante(cle);
  }, []);

  const enregistrer = useCallback((cle, instance) => {
    setEditeurs((prec) => {
      if (instance) return prec[cle] === instance ? prec : { ...prec, [cle]: instance };
      if (!(cle in prec)) return prec;
      const { [cle]: _retire, ...reste } = prec;
      return reste;
    });
  }, []);

  const annoncer = useCallback((m) => {
    clearTimeout(minuteurMessage.current);
    setMessage(m);
    if (m) minuteurMessage.current = setTimeout(() => setMessage(null), DUREE_MESSAGE_MS);
  }, []);

  useEffect(() => () => clearTimeout(minuteurMessage.current), []);

  const rendreFocus = useCallback(() => {
    const ed = editeurRef.current;
    if (ed && !ed.isDestroyed) ed.view.focus();
  }, []);

  const ouvrirLien = useCallback((ancre) => {
    const ed = editeurRef.current;
    if (!ed || ed.isDestroyed) return;
    const lienActif = ed.isActive('link');
    const bouton = ancre || (barreRef.current && barreRef.current.querySelector('[data-lien]'));
    setLien({ ancre: bouton, valeur: lienActif ? (ed.getAttributes('link').href || '') : '', lienActif });
  }, []);

  const fermerLien = useCallback(() => {
    setLien(null);
    rendreFocus();
  }, [rendreFocus]);

  const poserLien = useCallback((href) => {
    const ed = editeurRef.current;
    setLien(null);
    if (!ed || ed.isDestroyed) return;
    const chaine = ed.chain();
    if (ed.isActive('link')) chaine.extendMarkRange('link').setLink({ href }).run();
    else if (ed.state.selection.empty) chaine.insertContent({ type: 'text', text: href, marks: [{ type: 'link', attrs: { href } }] }).run();
    else chaine.setLink({ href }).run();
    ed.view.focus();
  }, []);

  const retirerLien = useCallback(() => {
    const ed = editeurRef.current;
    setLien(null);
    if (!ed || ed.isDestroyed) return;
    ed.chain().extendMarkRange('link').unsetLink().run();
    ed.view.focus();
  }, []);

  const ouvrirCarnet = useCallback((ancre) => {
    if (!editeurRef.current || editeurRef.current.isDestroyed) return;
    setCarnet({ ancre: ancre || null });
  }, []);

  const fermerCarnet = useCallback(() => {
    setCarnet(null);
    rendreFocus();
  }, [rendreFocus]);

  const ouvrirBloc = useCallback((type) => {
    const analyse = TYPES_ANALYSE.includes(type);
    if (!caseId || blocsMasques || (!analyse && !TYPES_INSERABLES.includes(type))) return;
    if (!editeurRef.current || editeurRef.current.isDestroyed) return;
    setBloc({ type, analyse });
  }, [caseId, blocsMasques]);

  const fermerBloc = useCallback(() => {
    setBloc(null);
    rendreFocus();
  }, [rendreFocus]);

  const insererBloc = useCallback((attrs) => {
    const ed = editeurRef.current;
    setBloc(null);
    if (!ed || ed.isDestroyed || blocsMasques) return;
    const ok = ed.chain().focus().insererBlocSource(attrs).run();
    annoncer({ texte: ok ? t('casedetail.redaction.blocs.insere', { libelle: resumeBloc(attrs) }) : t('casedetail.redaction.blocs.err_insertion') });
  }, [annoncer, blocsMasques, t]);

  const insererAnalyse = useCallback((attrs) => {
    const ed = editeurRef.current;
    const type = bloc ? bloc.type : attrs.type;
    setBloc(null);
    if (!ed || ed.isDestroyed || blocsMasques) return;
    const ok = ed.chain().focus().insererBlocAnalyse(attrs).run();
    annoncer({ texte: ok ? t('casedetail.redaction.analyses.inseree', { type: t(`casedetail.redaction.analyses.type_${type}`) }) : t('casedetail.redaction.analyses.err_insertion') });
  }, [annoncer, bloc, blocsMasques, t]);

  const ouvrirNote = useCallback((info) => {
    const ed = (info && info.editor) || editeurRef.current;
    if (!ed || ed.isDestroyed) return;
    const existante = noteDeSelection(ed.state);
    const ancre = (info && info.ancre) || (barreRef.current && barreRef.current.querySelector('[data-note]'));
    setNote({ editor: ed, ancre, texte: existante ? existante.noeud.attrs.texte : '' });
  }, []);

  const fermerNote = useCallback((rendre) => {
    const ouverte = note;
    setNote(null);
    if (rendre && ouverte && ouverte.editor && !ouverte.editor.isDestroyed) ouverte.editor.view.focus();
  }, [note]);

  const poserNote = useCallback((texte) => {
    const ouverte = note;
    setNote(null);
    if (!ouverte || !ouverte.editor || ouverte.editor.isDestroyed) return;
    const chaine = ouverte.editor.chain().focus();
    if (noteDeSelection(ouverte.editor.state)) chaine.modifierNote(texte).run();
    else chaine.insererNote(texte).run();
  }, [note]);

  const retirerNote = useCallback(() => {
    const ouverte = note;
    setNote(null);
    if (!ouverte || !ouverte.editor || ouverte.editor.isDestroyed) return;
    ouverte.editor.chain().focus().retirerNote().run();
  }, [note]);

  const notice = useCallback((code) => annoncer({ texte: t(`casedetail.redaction.restriction.notice.${code}`) }), [annoncer, t]);

  const openPassageRestriction = useCallback(({ editor: target, anchor }) => {
    const ed = target || editeurRef.current;
    if (!ed || ed.isDestroyed) return;
    if (blocsMasques) { notice('reviewer'); return; }
    if (!ed.isEditable) { notice('unavailable'); return; }
    const state = restrictionState(ed.state);
    setRestriction({ editor: ed, anchor: anchor || null, existing: state.existing, initial: state.attrs, noneSelected: state.empty });
  }, [blocsMasques, notice]);

  const openSectionAudiences = useCallback(({ key, title, anchor, editable }) => {
    if (blocsMasques) { notice('reviewer'); return; }
    if (!editable) { notice('unavailable'); return; }
    setRestriction({ section: key, title, anchor });
  }, [blocsMasques, notice]);

  const closeRestriction = useCallback((restoreFocus) => {
    setRestriction((open) => {
      if (restoreFocus && open) {
        if (open.editor && !open.editor.isDestroyed) open.editor.view.focus();
        else if (open.anchor && open.anchor.focus) open.anchor.focus();
      }
      return null;
    });
  }, []);

  const applyRestriction = (value) => {
    if (restriction.section) {
      restrictionMeta.setSectionAudiences(restriction.section, value.audiences);
    } else {
      const result = restrictSelection(restriction.editor, value);
      notice(result.ok ? 'restricted' : result.reason);
    }
    closeRestriction(true);
  };

  const liftFromDialog = () => {
    const result = liftRestriction(restriction.editor);
    notice(result.ok ? 'lifted' : result.reason);
    closeRestriction(true);
  };

  const insererEntree = useCallback(({ texte, source }) => {
    const ed = editeurRef.current;
    setCarnet(null);
    if (!ed || ed.isDestroyed) return;
    const contenu = contenuInsertion(texte, source);
    if (!contenu) return;
    ed.view.focus();
    ed.chain().insertContent(contenu.content).run();
    annoncer({ texte: ke('selecteur_inseree') });
  }, [annoncer, ke]);

  const aller = useCallback((cle) => {
    flushSync(() => basculer(cle, true));
    const bloc = racineRef.current && racineRef.current.querySelector(`[data-section-bloc="${cle}"], [data-section-fixe="${cle}"]`);
    if (bloc && bloc.scrollIntoView) {
      const reduit = typeof window.matchMedia === 'function' && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      bloc.scrollIntoView({ block: 'start', behavior: reduit ? 'auto' : 'smooth' });
    }
    const ed = editeursRef.current[cle];
    if (ed && !ed.isDestroyed) ed.view.focus();
    setCourante(cle);
    return ed || null;
  }, [basculer]);

  useEffect(() => {
    if (!apiRef) return undefined;
    apiRef.current = { aller };
    return () => { apiRef.current = null; };
  }, [apiRef, aller]);

  const prochaineVide = useCallback(() => {
    const debut = ordreCles.indexOf(courantRef.current);
    for (let i = 1; i <= ordreCles.length; i += 1) {
      const cle = ordreCles[(debut + i) % ordreCles.length];
      if (sectionSansContenu(etatsRef.current[cle])) {
        aller(cle);
        return;
      }
    }
  }, [aller, ordreCles]);

  const prochainIa = useCallback(() => {
    const debut = ordreCles.indexOf(courantRef.current);
    for (let i = 0; i <= ordreCles.length; i += 1) {
      const cle = ordreCles[(debut + i) % ordreCles.length];
      const ed = editeursRef.current[cle];
      if (!ed || ed.isDestroyed) continue;
      const apres = i === 0 && aFocalise.current ? ed.state.selection.from : -1;
      const plage = prochainePlageIa(ed, apres);
      if (!plage) continue;
      const cible = aller(cle);
      if (cible) cible.chain().focus().setTextSelection(Math.min(plage.from + 1, plage.to)).run();
      return;
    }
  }, [aller, ordreCles]);

  const deposer = useCallback((cle, entree) => {
    const { texte, source } = preparerEntree(entree.texte);
    const ok = source ? insererDansSection(doc, cle, texte, source) : insererDansSection(doc, cle, texte);
    basculer(cle, true);
    annoncer({ texte: ok ? ke('depose', { section: sectionLabel(cle) }) : k('insertion_impossible') });
  }, [doc, basculer, annoncer, ke, k, sectionLabel]);

  useEffect(() => {
    const surTouche = (e) => {
      if (!e.altKey || !actif) return;
      if (e.key !== 'F10' && e.key !== 'F9') return;
      const zone = e.key === 'F10'
        ? barreRef.current
        : document.querySelector('[data-contextuel="bulle"]') || document.querySelector('[data-contextuel="table"]');
      const entree = zone && zone.querySelector('button[tabindex="0"]:not(:disabled)');
      if (!entree) return;
      e.preventDefault();
      entree.focus();
    };
    document.addEventListener('keydown', surTouche);
    return () => document.removeEventListener('keydown', surTouche);
  }, [actif]);

  useEffect(() => {
    if (!actif) {
      setLien(null);
      setNote(null);
      setBloc(null);
      setRestriction(null);
    }
  }, [actif]);

  useLayoutEffect(() => {
    const el = racineRef.current;
    if (!el || !variables) return undefined;
    Object.entries(variables).forEach(([cle, valeur]) => el.style.setProperty(cle, valeur));
    return () => Object.keys(variables).forEach((cle) => el.style.removeProperty(cle));
  }, [variables]);

  const structureEditable = actif && !revue.estRelecteur;

  const addCustomSection = () => {
    if (!structureEditable) return;
    const key = addSection(doc, plan ? movableKeys(plan) : SECTIONS_EDITEUR, '');
    if (!key) {
      annoncer({ texte: t('casedetail.redaction.sections.limit') });
      return;
    }
    setAdded(key);
    setCourante(key);
    annoncer({ texte: t('casedetail.redaction.sections.added') });
  };

  const customControls = (key) => {
    const keys = movableKeys(plan);
    return {
      editable: structureEditable,
      title: (plan.ordre.find((entry) => entry.cle === key) || {}).titre || '',
      focusTitle: added === key,
      first: keys[0] === key,
      last: keys[keys.length - 1] === key,
      onRename: (title) => renameSection(doc, key, title),
      onMove: (step) => moveSection(doc, keys, key, step),
      onRemove: () => {
        const at = keys.indexOf(key);
        setCourante(keys[at - 1] || keys[at + 1] || SECTIONS_EDITEUR[0]);
        removeSection(doc, key);
        annoncer({ texte: t('casedetail.redaction.sections.removed') });
      },
    };
  };

  const insertCallout = (preset) => {
    const ed = editeurRef.current;
    if (!ed || ed.isDestroyed || blocsMasques) return;
    ed.commands.insertCallout(preset || {});
    ed.view.focus();
  };

  const rendreSection = (cle, titre, entree = null) => (
    <SectionEditeur
      custom={entree && entree.custom ? customControls(cle) : null}
      starter={entree && entree.starter && structureEditable ? entree.starter : ''}
      templateTitle={entree && structureEditable ? entree.templateTitle : undefined}
      onTemplateTitle={() => setTemplateTitle(doc, cle, entree.templateTitle)}
      blocks={sectionsModele.blocks}
      cle={cle}
      caseId={caseId}
      doc={doc}
      awareness={awareness}
      editable={actif}
      libelle={titre || sectionLabel(cle)}
      consigne={SECTIONS_EDITEUR.includes(cle) ? ke(`consigne_${cle}`) : t('casedetail.redaction.sections.placeholder')}
      ouvert={ouvertes[cle] !== false}
      onOuvert={basculer}
      onEtat={majEtat}
      onEditor={enregistrer}
      onFocusSection={surFocusSection}
      onMessage={annoncer}
      onLien={ouvrirLien}
      onCarnet={ouvrirCarnet}
      onNote={ouvrirNote}
      onBloc={caseId ? ouvrirBloc : undefined}
      onDepot={deposer}
      onRestrict={openPassageRestriction}
      audiences={restrictionMeta.sections[cle] || null}
      onSectionAudiences={openSectionAudiences}
      decalageFigures={(decalages[cle] || {}).figures || 0}
      decalageTableaux={(decalages[cle] || {}).tableaux || 0}
      decalageNotes={(decalages[cle] || {}).notes || 0}
      titresNumerotes={miseEnPage.reglages.titres_numerotes}
      confianceModele={styleModele.confiance}
    />
  );

  return (
    <div className="fl-redac-editeur" ref={racineRef} data-style-modele={variables ? '' : undefined}>
      <BarrePresence doc={doc} autres={autres} etat={etat} obsolete={obsolete} blocage={blocage} message={message} onRetry={onRetry} />
      <EtatModele statut={styleModele.statut} modele={styleModele.modele} onRecharger={styleModele.recharger} caseId={caseId} onChange={styleModele.recharger} peutChoisir={peutChoisirModele} />
      <BarreOutils editor={editeur} doc={doc} desactive={!actif} onLien={ouvrirLien} onCarnet={ouvrirCarnet} onNote={ouvrirNote} onBloc={caseId ? ouvrirBloc : undefined} blocsMasques={blocsMasques} blocks={sectionsModele.blocks} onCallout={insertCallout} onEchap={rendreFocus} barreRef={barreRef} onRestrict={openPassageRestriction} reportTlp={restrictionMeta.tlp} onReportTlp={restrictionMeta.setReportTlp} onMargins={pageMargins.margins ? setMarginsAnchor : undefined} />
      {marginsAnchor && pageMargins.margins && createPortal(
        <MarginsDialog
          anchor={marginsAnchor}
          layout={styleModele.layout}
          margins={pageMargins.margins}
          customized={pageMargins.customized}
          templateName={styleModele.modele ? styleModele.modele.nom : ''}
          editable={marginsEditable}
          reviewer={revue.estRelecteur}
          paper={paper}
          rulers={rulers}
          onChange={pageMargins.setMargin}
          onReset={pageMargins.reset}
          onRulers={setRulers}
          onClose={closeMargins}
        />,
        document.body,
      )}
      {restriction && createPortal(
        <RestrictionDialog
          anchor={restriction.anchor}
          title={restriction.section ? t('casedetail.redaction.restriction.section_title', { section: restriction.title }) : t('casedetail.redaction.restriction.restrict_passage')}
          withTlp={!restriction.section}
          initial={restriction.section ? { audiences: restrictionMeta.sections[restriction.section] || null } : restriction.initial}
          noneSelected={restriction.noneSelected}
          existing={restriction.section ? Boolean(restrictionMeta.sections[restriction.section]) : restriction.existing}
          reportTlp={restrictionMeta.tlp}
          onApply={applyRestriction}
          onLift={restriction.editor ? liftFromDialog : null}
          onCancel={closeRestriction}
        />,
        document.body,
      )}
      {lien && createPortal(
        <DialogueLien
          valeur={lien.valeur}
          lienActif={lien.lienActif}
          ancre={lien.ancre}
          onValider={poserLien}
          onAnnuler={fermerLien}
          onRetirer={retirerLien}
        />,
        document.body,
      )}
      {note && createPortal(
        <FenetreNote
          valeur={note.texte}
          ancre={note.ancre}
          onAppliquer={poserNote}
          onRetirer={retirerNote}
          onFermer={fermerNote}
        />,
        document.body,
      )}
      {carnet && createPortal(
        <SelecteurCarnet caseId={caseId} ancre={carnet.ancre} onChoisir={insererEntree} onAnnuler={fermerCarnet} />,
        document.body,
      )}
      {bloc && !bloc.analyse && createPortal(
        <DialogueBloc caseId={caseId} type={bloc.type} onInserer={insererBloc} onFermer={fermerBloc} />,
        document.body,
      )}
      {bloc && bloc.analyse && bloc.type === 'matrice_risque' && createPortal(
        <DialogueMatrice caseId={caseId} onValider={insererAnalyse} onFermer={fermerBloc} />,
        document.body,
      )}
      {bloc && bloc.analyse && bloc.type !== 'matrice_risque' && createPortal(
        <DialogueReleve caseId={caseId} type={bloc.type} onInserer={insererAnalyse} onFermer={fermerBloc} />,
        document.body,
      )}
      <div className="fl-redac-document">
      <PlanRapport
        plan={plan}
        etats={etats}
        courante={courante}
        presences={presences}
        onAller={aller}
        onProchaineVide={prochaineVide}
        onProchainIa={prochainIa}
        onAddSection={structureEditable ? addCustomSection : null}
      />
      <PageSheet layout={styleModele.layout} margins={pageMargins.margins} editable={marginsEditable} rulers={rulers} onChange={pageMargins.setMargin} onPaper={setPaper} toolbarRef={barreRef}>
      <article className="fl-redac-page" aria-label={ke('page')} ref={pageRef}>
        {variables && <ReperesPage cible={pageRef} hauteurUtile={variables['--rpt-hauteur-utile']} />}
        {sectionsModele.statut === 'erreur' && (
          <div className="fl-redac-modele fl-redac-modele-alerte" role="status" data-sections-modele-erreur>
            <span>{ke('modele_sections_erreur')}</span>
            <button type="button" className="fl-redac-action" onClick={sectionsModele.recharger}>{ke('reessayer')}</button>
          </div>
        )}
        {interim && doc && <InterimPanel caseId={caseId} doc={doc} last={interim} editable={structureEditable} onMessage={annoncer} />}
        {(plan ? plan.ordre : SECTIONS_EDITEUR.map((cle) => ({ type: 'reliee', cle }))).map((entree) => (
          entree.type === 'fixe' ? (
            <section key={entree.cle} className="fl-redac-section fl-redac-section-fixe" data-section-fixe={entree.cle} aria-labelledby={`fixe-${entree.cle}`}>
              <h3 className="fl-redac-section-titre" id={`fixe-${entree.cle}`}>{entree.titre}</h3>
              {entree.obligatoire && <p className="fl-redac-obligatoire">{ke('obligatoire')}</p>}
              <p className="fl-redac-texte-fixe">{entree.texte}</p>
            </section>
          ) : (
            <div key={entree.cle} className="fl-redac-bloc-modele">
              {entree.obligatoire && <p className="fl-redac-obligatoire">{ke('obligatoire')}</p>}
              {rendreSection(entree.cle, entree.titre, entree)}
            </div>
          )
        ))}
        {plan && plan.autres.length > 0 && (
          <div className="fl-redac-autres" data-autres-sections>
            <h2 className="fl-redac-autres-titre">{ke('autres_sections')}</h2>
            <p className="fl-redac-aide-generation">{ke('autres_sections_aide')}</p>
            {plan.autres.map((cle) => (
              <div key={cle} className="fl-redac-bloc-modele">{rendreSection(cle)}</div>
            ))}
          </div>
        )}
        {structureEditable && (
          <div className="fl-section-add">
            <button type="button" className="fl-redac-action" data-add-section onClick={addCustomSection}>{t('casedetail.redaction.sections.add')}</button>
            {!sectionsModele.plan && <span className="fl-section-add-note">{t('casedetail.redaction.sections.default_template_note')}</span>}
          </div>
        )}
      </article>
      </PageSheet>
      </div>
    </div>
  );
}
