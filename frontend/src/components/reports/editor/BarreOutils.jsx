import { Fragment, useCallback, useEffect, useReducer, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Bold, Italic, List, ListOrdered, Table, Link, Undo2, Redo2, ChevronDown, MoreHorizontal } from 'lucide-react';
import Menu from './Menu';
import MenuSurlignage from './MenuSurlignage';
import { TABLE_PAR_DEFAUT } from './commandes';
import { CONFIANCES, NATURES, natureAvecConfiance, natureDeSelection } from '../collab/natureParagraphe';
import { alignementDeSelection } from '../collab/alignementTexte';
import { ACCEPT_IMAGE } from './imageEnvoi';
import useMiseEnPage from './useMiseEnPage';
import { noteDeSelection } from '../collab/noteBasPage';
import { TYPES_INSERABLES } from '../collab/blocSource';
import { SLASH_ANALYSE, TYPES_ANALYSE } from '../collab/blocAnalyse';
import { TLP_LEVELS, TLP_LABELS } from '../collab/restriction.js';

const MAC = typeof navigator !== 'undefined' && /Mac|iP(hone|[oa]d)/.test(navigator.platform || '');
const DELAI_TIP_MS = 400;

function usePlus() { return useReducer((n) => n + 1, 0)[1]; }

const ALIGNEMENTS_OUTILS = [
  { id: 'aligner-gauche', valeur: null, cle: 'aligner_gauche' },
  { id: 'aligner-centre', valeur: 'centre', cle: 'aligner_centre' },
  { id: 'aligner-droite', valeur: 'droite', cle: 'aligner_droite' },
  { id: 'aligner-justifie', valeur: 'justifie', cle: 'aligner_justifie' },
];

const STYLES = [
  { id: 'texte', niveau: 0, cle: 'style_texte' },
  { id: 'titre1', niveau: 1, cle: 'style_1' },
  { id: 'titre2', niveau: 2, cle: 'style_2' },
  { id: 'titre3', niveau: 3, cle: 'style_3' },
];

export default function BarreOutils({ editor, doc = null, desactive, onLien, onCarnet, onNote, onBloc, blocsMasques = false, blocks = [], onCallout, onEchap, barreRef, onRestrict, reportTlp = null, onReportTlp, onMargins }) {
  const { t } = useTranslation();
  const k = (cle, o) => t(`casedetail.redaction.editeur.${cle}`, o);
  const maj = usePlus();
  const miseEnPage = useMiseEnPage(doc);
  const [courant, setCourant] = useState('style');
  const [menu, setMenu] = useState(null);
  const [tip, setTip] = useState(null);
  const minuterie = useRef(null);
  const choixImage = useRef(null);
  const interne = useRef(null);
  const barre = barreRef || interne;
  const inactif = desactive || !editor;
  const peutImage = Boolean(editor && !editor.isDestroyed && editor.storage.collageImage && editor.storage.collageImage.deposer);

  useEffect(() => {
    if (!editor) return undefined;
    editor.on('transaction', maj);
    return () => { editor.off('transaction', maj); };
  }, [editor, maj]);

  useEffect(() => () => clearTimeout(minuterie.current), []);

  const ctrl = MAC ? 'Cmd' : 'Ctrl';
  const touche = (suite) => `${ctrl}+${suite.replace('Shift', k('touche_maj'))}`;
  const aria = (suite) => `${MAC ? 'Meta' : 'Control'}+${suite}`;

  const actif = (nom, attrs) => Boolean(editor && !editor.isDestroyed && editor.isActive(nom, attrs));
  const niveau = [1, 2, 3].find((n) => actif('heading', { level: n })) || 0;
  const styleCourant = STYLES.find((s) => s.niveau === niveau);

  const exec = (fn) => {
    if (!editor || inactif) return;
    fn(editor.chain()).run();
    editor.view.focus();
  };

  const menuRef = useRef(null);
  menuRef.current = menu;
  const fermerMenu = useCallback((rendre) => {
    const ouvert = menuRef.current;
    if (rendre && ouvert && ouvert.ancre && ouvert.ancre.focus) ouvert.ancre.focus();
    setMenu(null);
  }, []);

  const apresMenu = (fn) => () => {
    setMenu(null);
    exec(fn);
  };

  const capacites = editor && !editor.isDestroyed ? editor.can() : null;
  const peutAnnuler = Boolean(capacites && typeof capacites.undo === 'function' && capacites.undo());
  const peutRetablir = Boolean(capacites && typeof capacites.redo === 'function' && capacites.redo());

  const etatNature = editor && !editor.isDestroyed
    ? natureDeSelection(editor.state)
    : { applicable: false, nature: null, confiance: null };
  const libelleNature = etatNature.nature ? k(`repere_${etatNature.nature}`) : k('nature_aucun');

  const alignementCourant = editor && !editor.isDestroyed ? alignementDeSelection(editor.state) : null;
  const surligne = actif('highlight');
  const couleurSurlignage = surligne ? editor.getAttributes('highlight').couleur : null;

  const peutNote = Boolean(editor && !editor.isDestroyed && (noteDeSelection(editor.state) || (typeof editor.can().insererNote === 'function' && editor.can().insererNote('x'))));

  const caseMiseEnPage = (cle, libelle) => ({
    id: cle,
    libelle,
    check: true,
    coche: miseEnPage.reglages[cle],
    onSelect: () => {
      setMenu(null);
      miseEnPage.definir(cle, !miseEnPage.reglages[cle]);
      if (editor && !editor.isDestroyed) editor.view.focus();
    },
  });

  const tlpItem = (level, label) => ({
    id: `tlp-${level || 'none'}`,
    libelle: label,
    radio: true,
    coche: reportTlp === level,
    desactive: blocsMasques,
    onSelect: () => {
      setMenu(null);
      onReportTlp(level);
      if (editor && !editor.isDestroyed) editor.view.focus();
    },
  });

  const MENUS = {
    mise_en_page: () => ({
      nom: k('mise_en_page'),
      items: [
        caseMiseEnPage('table_matieres', k('mise_en_page_table_matieres')),
        caseMiseEnPage('liste_figures', k('mise_en_page_liste_figures')),
        caseMiseEnPage('titres_numerotes', k('mise_en_page_titres_numerotes')),
        ...(onMargins ? [
          { sep: true },
          {
            id: 'margins',
            libelle: t('casedetail.redaction.page.menu'),
            onSelect: () => {
              const anchor = menu.ancre;
              setMenu(null);
              onMargins(anchor);
            },
          },
        ] : []),
        ...(onReportTlp ? [
          { sep: true },
          { groupe: t(`casedetail.redaction.restriction.${blocsMasques ? 'report_tlp_locked' : 'report_tlp'}`) },
          tlpItem(null, t('casedetail.redaction.restriction.tlp_none')),
          ...TLP_LEVELS.map((level) => tlpItem(level, TLP_LABELS[level])),
        ] : []),
      ],
    }),
    nature: () => {
      const confianceOk = etatNature.applicable && natureAvecConfiance(etatNature.nature);
      return {
        nom: k('nature_titre'),
        items: [
          { id: 'nature-aucun', libelle: k('nature_aucun'), radio: true, coche: !etatNature.nature, desactive: !etatNature.applicable, onSelect: apresMenu((c) => c.definirNature(null)) },
          ...NATURES.map((n) => ({
            id: `nature-${n}`, libelle: k(`repere_${n}`), radio: true, coche: etatNature.nature === n, desactive: !etatNature.applicable, onSelect: apresMenu((c) => c.definirNature(n)),
          })),
          { sep: true },
          ...CONFIANCES.map((n) => ({
            id: `confiance-${n}`, libelle: k(`menu_confiance_${n}`), radio: true, coche: etatNature.confiance === n && confianceOk, desactive: !confianceOk, onSelect: apresMenu((c) => c.definirConfiance(n)),
          })),
        ],
      };
    },
    style: () => ({
      nom: k('style'),
      items: STYLES.map((s) => ({
        id: s.id,
        libelle: k(s.cle),
        radio: true,
        coche: s.niveau === niveau,
        onSelect: apresMenu((c) => (s.niveau === 0 ? c.setParagraph() : c.setHeading({ level: s.niveau }))),
      })),
    }),
    inserer: () => ({
      nom: k('inserer'),
      items: [
        { id: 'tableau', libelle: k('tableau'), onSelect: apresMenu((c) => c.insertTable(TABLE_PAR_DEFAUT)) },
        { id: 'taches', libelle: k('liste_taches'), kbd: touche('Shift+9'), onSelect: apresMenu((c) => c.toggleTaskList()) },
        { id: 'code', libelle: k('bloc_code'), onSelect: apresMenu((c) => c.toggleCodeBlock()) },
        { id: 'citation', libelle: k('citation'), kbd: touche('Shift+B'), onSelect: apresMenu((c) => c.toggleBlockquote()) },
        { sep: true },
        { id: 'carnet', libelle: k('carnet_entree'), onSelect: () => { setMenu(null); if (onCarnet) onCarnet(null); } },
        { id: 'source', libelle: k('source'), onSelect: () => { setMenu(null); if (onLien) onLien(null); } },
        ...(onCallout && !blocsMasques
          ? [
            { sep: true },
            { groupe: t('casedetail.redaction.callout.group') },
            ...blocks.map((block) => ({
              id: `callout-${block.id}`, libelle: block.title || t('casedetail.redaction.callout.untitled'), onSelect: () => { setMenu(null); onCallout(block); },
            })),
            { id: 'callout', libelle: t('casedetail.redaction.callout.empty'), onSelect: () => { setMenu(null); onCallout(null); } },
          ]
          : []),
        ...(onBloc && !blocsMasques
          ? [
            { sep: true },
            { groupe: k('inserer_groupe_dossier') },
            ...TYPES_INSERABLES.map((type) => ({
              id: `bloc-${type}`, libelle: k(`bloc_${type}`), note: `/${type}`, onSelect: () => { setMenu(null); onBloc(type); },
            })),
            { groupe: k('inserer_groupe_analyse') },
            ...TYPES_ANALYSE.map((type) => ({
              id: `analyse-${type}`, libelle: k(`analyse_${type}`), note: SLASH_ANALYSE[type], onSelect: () => { setMenu(null); onBloc(type); },
            })),
          ]
          : []),
      ],
    }),
    plus: () => ({
      nom: k('plus'),
      items: [
        { id: 'souligne', libelle: k('souligne'), kbd: touche('U'), check: true, coche: actif('underline'), onSelect: apresMenu((c) => c.toggleUnderline()) },
        { id: 'barre', libelle: k('barre_texte'), check: true, coche: actif('strike'), onSelect: apresMenu((c) => c.toggleStrike()) },
        { id: 'code', libelle: k('code_ligne'), kbd: touche('E'), check: true, coche: actif('code'), onSelect: apresMenu((c) => c.toggleCode()) },
        { sep: true },
        { id: 'citation', libelle: k('citation'), kbd: touche('Shift+B'), check: true, coche: actif('blockquote'), onSelect: apresMenu((c) => c.toggleBlockquote()) },
        { id: 'bloc', libelle: k('bloc_code'), check: true, coche: actif('codeBlock'), onSelect: apresMenu((c) => c.toggleCodeBlock()) },
        { id: 'taches', libelle: k('liste_taches'), kbd: touche('Shift+9'), check: true, coche: actif('taskList'), onSelect: apresMenu((c) => c.toggleTaskList()) },
      ],
    }),
  };

  const ouvrirMenu = (id, ancre) => {
    clearTimeout(minuterie.current);
    setTip(null);
    setMenu((m) => (m && m.id === id ? null : { id, ancre }));
  };

  const cacherTip = () => {
    clearTimeout(minuterie.current);
    setTip(null);
  };

  const montrerTip = (bouton) => {
    clearTimeout(minuterie.current);
    if (menu || !bouton.dataset.tip) return;
    minuterie.current = setTimeout(() => {
      const r = bouton.getBoundingClientRect();
      setTip({ texte: bouton.dataset.tip, kbd: bouton.dataset.kbd || '', x: r.left, y: r.bottom + 8 });
    }, DELAI_TIP_MS);
  };

  const surSouris = (e) => {
    const b = e.target.closest ? e.target.closest('[data-tip]') : null;
    if (b && !b.disabled) montrerTip(b);
    else cacherTip();
  };

  const surFocus = (e) => {
    const b = e.target.closest ? e.target.closest('[data-outil]') : null;
    if (b) setCourant(b.dataset.outil);
    let visible = false;
    try { visible = e.target.matches(':focus-visible'); } catch { visible = false; }
    if (visible && e.target.dataset.tip) montrerTip(e.target);
    else cacherTip();
  };

  const surTouche = (e) => {
    if (!e.currentTarget.contains(e.target)) return;
    const boutons = [...e.currentTarget.querySelectorAll('[data-outil]:not(:disabled)')];
    const i = boutons.indexOf(document.activeElement);
    if (e.key === 'Escape') {
      if (menu) return;
      e.preventDefault();
      cacherTip();
      if (onEchap) onEchap();
      return;
    }
    if (i < 0) return;
    let n = -1;
    if (e.key === 'ArrowRight') n = (i + 1) % boutons.length;
    else if (e.key === 'ArrowLeft') n = (i - 1 + boutons.length) % boutons.length;
    else if (e.key === 'Home') n = 0;
    else if (e.key === 'End') n = boutons.length - 1;
    if (n < 0) return;
    e.preventDefault();
    boutons[n].focus();
  };

  const attrs = (id, libelle, suite) => ({
    'data-outil': id,
    'data-tip': libelle,
    'data-kbd': suite ? touche(suite) : '',
    tabIndex: courant === id ? 0 : -1,
    disabled: inactif,
    ...(suite ? { 'aria-keyshortcuts': aria(suite) } : {}),
  });

  const Sep = () => <span className="fl-redac-sep" role="separator" aria-orientation="vertical" />;
  const garderFocus = (e) => { if (e.target.closest && e.target.closest('button')) e.preventDefault(); };

  const bascule = (id, Icone, libelle, suite, fn, nomActif) => (
    <button
      type="button"
      className="fl-redac-outil"
      aria-label={libelle}
      aria-pressed={actif(nomActif) ? 'true' : 'false'}
      onClick={() => exec(fn)}
      {...attrs(id, libelle, suite)}
    >
      <Icone size={16} aria-hidden="true" />
    </button>
  );

  const declencheur = (id, contenu, libelle, extra = {}) => (
    <button
      type="button"
      className={`fl-redac-outil ${extra.mot ? 'fl-redac-outil-mot' : ''}`}
      aria-haspopup="menu"
      aria-expanded={menu && menu.id === id ? 'true' : 'false'}
      aria-label={extra.nom || (extra.mot ? undefined : libelle)}
      data-menu={id}
      onClick={(e) => ouvrirMenu(id, e.currentTarget)}
      {...attrs(id, libelle)}
    >
      {contenu}
    </button>
  );

  const definition = menu && MENUS[menu.id] ? MENUS[menu.id]() : null;

  const texteBascule = (id, contenu, libelle, presse, fn) => (
    <button
      type="button"
      className="fl-redac-outil fl-redac-outil-mot"
      aria-label={libelle}
      aria-pressed={presse ? 'true' : 'false'}
      onClick={() => exec(fn)}
      {...attrs(id, libelle)}
    >
      {contenu}
    </button>
  );

  return (
    <>
      <div
        className="fl-redac-barre-outils"
        role="toolbar"
        aria-label={k('barre')}
        aria-orientation="horizontal"
        ref={barre}
        onMouseDown={garderFocus}
        onMouseOver={surSouris}
        onMouseOut={cacherTip}
        onFocus={surFocus}
        onBlur={cacherTip}
        onKeyDown={surTouche}
      >
        {declencheur('style', (<><span>{k(styleCourant.cle)}</span><ChevronDown size={12} aria-hidden="true" /></>), k('style'), { mot: true, nom: `${k('style')} : ${k(styleCourant.cle)}` })}
        <Sep />
        {bascule('gras', Bold, k('gras'), 'B', (c) => c.toggleBold(), 'bold')}
        {bascule('italique', Italic, k('italique'), 'I', (c) => c.toggleItalic(), 'italic')}
        <Sep />
        {texteBascule('exposant', k('exposant_court'), k('exposant'), actif('superscript'), (c) => c.toggleSuperscript())}
        {texteBascule('indice', k('indice_court'), k('indice'), actif('subscript'), (c) => c.toggleSubscript())}
        <button
          type="button"
          className="fl-redac-outil fl-redac-outil-mot"
          aria-haspopup="menu"
          aria-expanded={menu && menu.id === 'surlignage' ? 'true' : 'false'}
          aria-label={Number.isInteger(couleurSurlignage) ? `${k('surlignage')} : ${k('surlignage_couleur', { n: couleurSurlignage + 1 })}` : k('surlignage')}
          data-menu="surlignage"
          onClick={(e) => ouvrirMenu('surlignage', e.currentTarget)}
          {...attrs('surlignage', k('surlignage_aide'))}
        >
          <span>{k('surlignage')}</span>
          <ChevronDown size={12} aria-hidden="true" />
        </button>
        <Sep />
        {ALIGNEMENTS_OUTILS.map((a) => (
          <Fragment key={a.id}>
            {texteBascule(a.id, k(a.cle), k(`${a.cle}_aide`), alignementCourant === a.valeur, (c) => c.definirAlignement(a.valeur))}
          </Fragment>
        ))}
        <Sep />
        <button
          type="button"
          className="fl-redac-outil fl-redac-outil-mot"
          aria-label={k('saut_page')}
          onClick={() => exec((c) => c.insererSautPage())}
          {...attrs('saut-page', k('saut_page_aide'))}
        >
          {k('saut_page')}
        </button>
        <button
          type="button"
          className="fl-redac-outil fl-redac-outil-mot"
          aria-label={k('image')}
          aria-haspopup="dialog"
          onClick={() => { if (!inactif && peutImage && choixImage.current) choixImage.current.click(); }}
          {...attrs('image', k('image_aide'))}
          disabled={inactif || !peutImage}
        >
          {k('image')}
        </button>
        <button
          type="button"
          className="fl-redac-outil fl-redac-outil-mot"
          aria-label={k('note')}
          aria-haspopup="dialog"
          data-note="1"
          onClick={(e) => { if (!inactif && peutNote && onNote) onNote(e.currentTarget); }}
          {...attrs('note', k('note_aide'))}
          disabled={inactif || !peutNote}
        >
          {k('note')}
        </button>
        {onRestrict && (
          <button
            type="button"
            className="fl-redac-outil fl-redac-outil-mot"
            aria-label={t('casedetail.redaction.restriction.restrict_passage')}
            aria-haspopup="dialog"
            aria-disabled={blocsMasques ? 'true' : 'false'}
            onClick={(e) => { if (!inactif) onRestrict({ editor, anchor: e.currentTarget }); }}
            {...attrs('restrict', t(`casedetail.redaction.restriction.${blocsMasques ? 'notice.reviewer' : 'restrict_passage'}`))}
          >
            {t('casedetail.redaction.restriction.restrict_short')}
          </button>
        )}
        <input
          ref={choixImage}
          type="file"
          hidden
          tabIndex={-1}
          accept={ACCEPT_IMAGE}
          multiple
          onChange={(e) => {
            const fichiers = Array.from(e.target.files || []);
            e.target.value = '';
            if (fichiers.length && peutImage) editor.storage.collageImage.deposer(fichiers);
          }}
        />
        <Sep />
        {bascule('puces', List, k('liste_puces'), 'Shift+8', (c) => c.toggleBulletList(), 'bulletList')}
        {bascule('numerotee', ListOrdered, k('liste_num'), 'Shift+7', (c) => c.toggleOrderedList(), 'orderedList')}
        <Sep />
        <button
          type="button"
          className="fl-redac-outil"
          aria-label={k('tableau_inserer')}
          onClick={() => exec((c) => c.insertTable(TABLE_PAR_DEFAUT))}
          {...attrs('tableau', k('tableau_inserer'))}
        >
          <Table size={16} aria-hidden="true" />
        </button>
        <button
          type="button"
          className="fl-redac-outil"
          aria-label={k('lien')}
          aria-haspopup="dialog"
          data-lien="1"
          onClick={(e) => { if (!inactif && onLien) onLien(e.currentTarget); }}
          {...attrs('lien', k('lien'), 'K')}
        >
          <Link size={16} aria-hidden="true" />
        </button>
        <Sep />
        <button
          type="button"
          className="fl-redac-outil"
          aria-label={k('undo')}
          aria-disabled={peutAnnuler ? 'false' : 'true'}
          onClick={() => { if (peutAnnuler) exec((c) => c.undo()); }}
          {...attrs('undo', k('undo'), 'Z')}
        >
          <Undo2 size={16} aria-hidden="true" />
        </button>
        <button
          type="button"
          className="fl-redac-outil"
          aria-label={k('redo')}
          aria-disabled={peutRetablir ? 'false' : 'true'}
          onClick={() => { if (peutRetablir) exec((c) => c.redo()); }}
          {...attrs('redo', k('redo'), 'Shift+Z')}
        >
          <Redo2 size={16} aria-hidden="true" />
        </button>
        <Sep />
        {declencheur('inserer', (<><span>{k('inserer')}</span><ChevronDown size={12} aria-hidden="true" /></>), k('inserer_aide'), { mot: true })}
        {declencheur('nature', (<><span>{etatNature.nature ? libelleNature : k('nature_court')}</span><ChevronDown size={12} aria-hidden="true" /></>), k('nature_aide'), { mot: true, nom: `${k('nature_titre')} : ${libelleNature}` })}
        <button
          type="button"
          className="fl-redac-outil fl-redac-outil-mot"
          aria-haspopup="menu"
          aria-expanded={menu && menu.id === 'mise_en_page' ? 'true' : 'false'}
          data-menu="mise_en_page"
          onClick={(e) => ouvrirMenu('mise_en_page', e.currentTarget)}
          {...attrs('mise_en_page', k('mise_en_page_aide'))}
          disabled={inactif || !doc}
        >
          <span>{k('mise_en_page')}</span>
          <ChevronDown size={12} aria-hidden="true" />
        </button>
        <span className="fl-redac-barre-espace" />
        {declencheur('plus', <MoreHorizontal size={16} aria-hidden="true" />, k('plus'))}
      </div>
      {tip && (
        <div className="fl-redac-tip" role="presentation" ref={(el) => { if (el) { el.style.top = `${tip.y}px`; el.style.left = `${Math.max(8, tip.x)}px`; } }}>
          <span>{tip.texte}</span>
          {tip.kbd && <span className="fl-redac-kbd">{tip.kbd}</span>}
        </div>
      )}
      {menu && definition && (
        <Menu nom={definition.nom} items={definition.items} ancre={menu.ancre} onFermer={fermerMenu} />
      )}
      {menu && menu.id === 'surlignage' && (
        <MenuSurlignage
          nom={k('surlignage')}
          ancre={menu.ancre}
          actuel={Number.isInteger(couleurSurlignage) ? couleurSurlignage : null}
          libelleCouleur={(i) => k('surlignage_couleur', { n: i + 1 })}
          libelleRetirer={k('surlignage_retirer')}
          onChoisir={(i) => apresMenu((c) => c.definirSurlignage(i))()}
          onRetirer={apresMenu((c) => c.retirerSurlignage())}
          onFermer={fermerMenu}
        />
      )}
    </>
  );
}
