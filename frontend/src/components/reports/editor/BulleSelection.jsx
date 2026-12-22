import { useContext, useEffect, useLayoutEffect, useReducer, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Bold, Italic, Code, Link, Paperclip } from 'lucide-react';
import { plagesIa } from './etatSection';
import { ContexteCommentaires } from '../revue/contexteCommentaires';

const MAC = typeof navigator !== 'undefined' && /Mac|iP(hone|[oa]d)/.test(navigator.platform || '');
const CTRL = MAC ? 'Meta' : 'Control';

export default function BulleSelection({ editor, rect, onValider, onLien, onSource, onFermer, onRestrict = null, restrictReason = '' }) {
  const { t } = useTranslation();
  const k = (cle) => t(`casedetail.redaction.editeur.${cle}`);
  const ref = useRef(null);
  const commentaires = useContext(ContexteCommentaires);
  const [courant, setCourant] = useState(0);
  const [, maj] = useReducer((n) => n + 1, 0);

  useEffect(() => {
    editor.on('transaction', maj);
    return () => { editor.off('transaction', maj); };
  }, [editor]);

  useLayoutEffect(() => {
    const el = ref.current;
    if (!el || !rect) return;
    const largeur = el.offsetWidth;
    const hauteur = el.offsetHeight;
    let haut = rect.top - hauteur - 8;
    if (haut < 4) haut = rect.bottom + 8;
    const gauche = rect.left + rect.width / 2 - largeur / 2;
    el.style.top = `${haut}px`;
    el.style.left = `${Math.max(8, Math.min(gauche, window.innerWidth - largeur - 8))}px`;
  }, [rect]);

  const actif = (nom) => !editor.isDestroyed && editor.isActive(nom);
  const { from, to } = editor.state.selection;
  const avecIa = !editor.isDestroyed && plagesIa(editor, from, to).length > 0;
  const agir = (fn) => () => { fn(editor.chain().focus()).run(); };

  const outils = [
    { id: 'gras', Icone: Bold, libelle: k('gras'), nom: 'bold', cle: `${CTRL}+B`, onClick: agir((c) => c.toggleBold()) },
    { id: 'italique', Icone: Italic, libelle: k('italique'), nom: 'italic', cle: `${CTRL}+I`, onClick: agir((c) => c.toggleItalic()) },
    { id: 'code', Icone: Code, libelle: k('code_ligne'), nom: 'code', cle: `${CTRL}+E`, onClick: agir((c) => c.toggleCode()) },
  ];

  const surTouche = (e) => {
    const boutons = [...ref.current.querySelectorAll('button')];
    const i = boutons.indexOf(document.activeElement);
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      onFermer(true);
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
    setCourant(n);
    boutons[n].focus();
  };

  let rang = 0;
  const tab = () => { const r = rang; rang += 1; return courant === r ? 0 : -1; };

  return (
    <div
      className="fl-redac-bulle"
      role="toolbar"
      aria-label={k('bulle_titre')}
      aria-keyshortcuts="Alt+F9"
      data-contextuel="bulle"
      ref={ref}
      onMouseDown={(e) => { if (e.target.closest && e.target.closest('button')) e.preventDefault(); }}
      onKeyDown={surTouche}
    >
      {outils.map(({ id, Icone, libelle, nom, cle, onClick }) => (
        <button
          key={id}
          type="button"
          className="fl-redac-outil"
          aria-label={libelle}
          aria-pressed={actif(nom) ? 'true' : 'false'}
          aria-keyshortcuts={cle}
          tabIndex={tab()}
          onClick={onClick}
        >
          <Icone size={16} aria-hidden="true" />
        </button>
      ))}
      <button
        type="button"
        className="fl-redac-outil"
        aria-label={k('lien')}
        aria-haspopup="dialog"
        aria-pressed={actif('link') ? 'true' : 'false'}
        aria-keyshortcuts={`${CTRL}+K`}
        tabIndex={tab()}
        onClick={(e) => onLien(e.currentTarget)}
      >
        <Link size={16} aria-hidden="true" />
      </button>
      {onSource && !actif('code') && (
        <button
          type="button"
          className="fl-redac-outil"
          aria-label={t('liens.relier')}
          aria-haspopup="dialog"
          tabIndex={tab()}
          onClick={(e) => onSource(e.currentTarget)}
        >
          <Paperclip size={16} aria-hidden="true" />
        </button>
      )}
      {onRestrict && (
        <button
          type="button"
          className="fl-redac-outil fl-redac-outil-mot"
          aria-label={t('casedetail.redaction.restriction.restrict_passage')}
          aria-haspopup="dialog"
          aria-disabled={restrictReason ? 'true' : 'false'}
          title={restrictReason}
          tabIndex={tab()}
          onClick={(e) => onRestrict(e.currentTarget)}
        >
          {t('casedetail.redaction.restriction.restrict_short')}
        </button>
      )}
      {commentaires && from !== to && (
        <button type="button" className="fl-redac-outil fl-redac-outil-mot" tabIndex={tab()} onClick={() => commentaires.commenter(editor)}>{k('commenter')}</button>
      )}
      {avecIa && (
        <button type="button" className="fl-redac-outil fl-redac-outil-mot" tabIndex={tab()} onClick={onValider}>{k('ia_valider')}</button>
      )}
    </div>
  );
}
