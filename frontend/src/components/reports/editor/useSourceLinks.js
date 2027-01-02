import { useCallback, useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { poserSource, ajouterRefs, retirerRef, retirerSource, marquerVerifie, liensSur, cleRefs, REFS_MAX } from '../collab/lienSource';
import { rectDe } from './editorRect';

export default function useSourceLinks({ editor, editable, onMessage }) {
  const { t } = useTranslation();
  const [ficheLien, setFicheLien] = useState(null);
  const [selecteur, setSelecteur] = useState(null);
  const [etatLiens, setEtatLiens] = useState({ erreur: null, chargement: false, n: 0 });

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
    if (!editable) setSelecteur(null);
  }, [editable]);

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
    if (!(from < to)) return false;
    const plage = liensSur(editor.state, from);
    const dedans = plage && plage.from <= from && to <= plage.to;
    setFicheLien(null);
    setSelecteur({
      mode: dedans ? 'ajouter' : 'poser',
      from: dedans ? plage.from : from,
      to: dedans ? plage.to : to,
      texte: editor.state.doc.textBetween(from, to, '\n', '\n'),
      existantes: dedans ? plage.refs : [],
      rect: rectDe(editor, from, to),
    });
    return true;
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

  return {
    ficheLien, selecteur, etatLiens,
    openCard: setFicheLien, setLinkState: setEtatLiens,
    fermerFicheLien, fermerSelecteur, lireLien, verifierLien, retirerRefLien, retirerLien, ajouterLien, ouvrirSelecteur, relierSelecteur,
  };
}
