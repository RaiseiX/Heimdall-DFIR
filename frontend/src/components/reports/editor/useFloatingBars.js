import { useCallback, useEffect, useRef, useState } from 'react';
import { plagesIa } from './etatSection';
import { rectDe } from './editorRect';

const DELAI_SURVOL_MS = 150;
const DELAI_MASQUE_MS = 280;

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

export default function useFloatingBars({ editor, editable }) {
  const [cible, setCible] = useState(null);
  const [bulle, setBulle] = useState(null);
  const [tableEl, setTableEl] = useState(null);
  const [imageEl, setImageEl] = useState(null);
  const minuteurSurvol = useRef(null);
  const minuteurMasque = useRef(null);
  const barreIa = useRef(null);
  const zoneBulle = useRef(null);
  const zoneTable = useRef(null);
  const zoneImage = useRef(null);
  const bulleFermee = useRef(null);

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
    if (editable) return;
    setCible(null);
    setBulle(null);
    setTableEl(null);
    setImageEl(null);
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

  const fermerBulle = (rendre) => {
    const { from, to } = editor.state.selection;
    bulleFermee.current = `${from}:${to}`;
    setBulle(null);
    if (rendre) editor.view.focus();
  };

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

  const dismissOnEscape = (view) => {
    if (!bulle) return false;
    const { from, to } = view.state.selection;
    bulleFermee.current = `${from}:${to}`;
    setBulle(null);
    return true;
  };

  return {
    cible, bulle, tableEl, imageEl,
    barreIa, zoneBulle, zoneTable, zoneImage,
    surSurvol, surSortie, planifierMasque, fermerBulle, sortieFocusBulle, sortieFocusTable, sortieFocusImage, dismissOnEscape,
    keepPassage: () => clearTimeout(minuteurMasque.current),
    hidePassage: () => setCible(null),
    hideSelectionBar: () => setBulle(null),
  };
}
