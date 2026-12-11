import { useCallback, useEffect, useLayoutEffect, useReducer, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { ChevronDown } from 'lucide-react';
import Menu from './Menu';

function enTeteActif(editor) {
  const { $from } = editor.state.selection;
  for (let d = $from.depth; d > 0; d -= 1) {
    const noeud = $from.node(d);
    if (noeud.type.name === 'table') {
      const premiere = noeud.firstChild && noeud.firstChild.firstChild;
      return Boolean(premiere && premiere.type.name === 'tableHeader');
    }
  }
  return false;
}

export default function BarreTableau({ editor, table, onFermer }) {
  const { t } = useTranslation();
  const k = (cle) => t(`casedetail.redaction.editeur.${cle}`);
  const ref = useRef(null);
  const [courant, setCourant] = useState(0);
  const [menu, setMenu] = useState(null);
  const [, maj] = useReducer((n) => n + 1, 0);

  useEffect(() => {
    editor.on('transaction', maj);
    return () => { editor.off('transaction', maj); };
  }, [editor]);

  const placer = useCallback(() => {
    const el = ref.current;
    if (!el || !table || !table.isConnected) return;
    const r = table.getBoundingClientRect();
    const hauteur = el.offsetHeight;
    el.style.top = `${Math.max(4, r.top - hauteur - 4)}px`;
    el.style.left = `${Math.max(8, Math.min(r.left, window.innerWidth - el.offsetWidth - 8))}px`;
  }, [table]);

  useLayoutEffect(() => { placer(); });

  useEffect(() => {
    window.addEventListener('scroll', placer, true);
    window.addEventListener('resize', placer);
    return () => {
      window.removeEventListener('scroll', placer, true);
      window.removeEventListener('resize', placer);
    };
  }, [placer]);

  const agir = (fn) => () => {
    editor.view.focus();
    fn(editor.chain()).run();
  };
  const entete = enTeteActif(editor);

  const surTouche = (e) => {
    if (menu) return;
    const boutons = [...ref.current.querySelectorAll('button')];
    const i = boutons.indexOf(document.activeElement);
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      onFermer();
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

  const fermerMenu = useCallback((rendre) => {
    setMenu((m) => {
      if (rendre && m && m.ancre && m.ancre.focus) m.ancre.focus();
      return null;
    });
  }, []);

  const apres = (fn) => () => { setMenu(null); agir(fn)(); };

  const boutons = [
    { id: 'ligne', libelle: k('table_ligne'), onClick: agir((c) => c.addRowAfter()) },
    { id: 'colonne', libelle: k('table_colonne'), onClick: agir((c) => c.addColumnAfter()) },
    { id: 'entete', libelle: k('table_entete'), presse: entete, onClick: agir((c) => c.toggleHeaderRow()) },
  ];

  return (
    <>
      <div
        className="fl-redac-bulle fl-redac-bulle-table"
        role="toolbar"
        aria-label={k('table_barre')}
        aria-keyshortcuts="Alt+F9"
        data-contextuel="table"
        ref={ref}
        onMouseDown={(e) => { if (e.target.closest && e.target.closest('button')) e.preventDefault(); }}
        onKeyDown={surTouche}
      >
        {boutons.map(({ id, libelle, presse, onClick }, i) => (
          <button
            key={id}
            type="button"
            className="fl-redac-outil fl-redac-outil-mot"
            {...(presse === undefined ? {} : { 'aria-pressed': presse ? 'true' : 'false' })}
            tabIndex={courant === i ? 0 : -1}
            onClick={onClick}
          >
            {libelle}
          </button>
        ))}
        <button
          type="button"
          className="fl-redac-outil fl-redac-outil-mot"
          aria-haspopup="menu"
          aria-expanded={menu ? 'true' : 'false'}
          tabIndex={courant === boutons.length ? 0 : -1}
          onClick={(e) => { const ancre = e.currentTarget; setMenu((m) => (m ? null : { ancre })); }}
        >
          {k('table_supprimer')}
          <ChevronDown size={12} aria-hidden="true" />
        </button>
      </div>
      {menu && (
        <Menu
          nom={k('table_supprimer')}
          ancre={menu.ancre}
          onFermer={fermerMenu}
          items={[
            { id: 'ligne', libelle: k('table_suppr_ligne'), onSelect: apres((c) => c.deleteRow()) },
            { id: 'colonne', libelle: k('table_suppr_colonne'), onSelect: apres((c) => c.deleteColumn()) },
            { sep: true },
            { id: 'table', libelle: k('table_suppr_table'), onSelect: apres((c) => c.deleteTable()) },
          ]}
        />
      )}
    </>
  );
}
