import { useCallback, useEffect, useLayoutEffect, useReducer, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import ChampLegende from './ChampLegende';
import { imageDeSelection } from '../collab/imageRapport';

const LARGEURS = [25, 50, 75, 100];
const ALIGNEMENTS = [
  { id: 'gauche', valeur: 'gauche', cle: 'image_gauche' },
  { id: 'centre', valeur: null, cle: 'image_centre' },
  { id: 'droite', valeur: 'droite', cle: 'image_droite' },
];

export default function BarreImage({ editor, image, onFermer }) {
  const { t } = useTranslation();
  const k = (cle, options) => t(`casedetail.redaction.editeur.${cle}`, options);
  const ref = useRef(null);
  const [courant, setCourant] = useState(0);
  const [dialogue, setDialogue] = useState(null);
  const [, maj] = useReducer((n) => n + 1, 0);

  useEffect(() => {
    editor.on('transaction', maj);
    return () => { editor.off('transaction', maj); };
  }, [editor]);

  const placer = useCallback(() => {
    const el = ref.current;
    if (!el || !image || !image.isConnected) return;
    const r = image.getBoundingClientRect();
    el.style.top = `${Math.max(4, r.top - el.offsetHeight - 4)}px`;
    el.style.left = `${Math.max(8, Math.min(r.left, window.innerWidth - el.offsetWidth - 8))}px`;
  }, [image]);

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

  const cible = imageDeSelection(editor.state);
  const largeur = cible && cible.noeud.attrs.largeur ? cible.noeud.attrs.largeur : 100;
  const alignement = cible ? cible.noeud.attrs.alignement || null : null;
  const legende = cible && cible.noeud.attrs.legende ? cible.noeud.attrs.legende : '';

  const boutons = [
    ...LARGEURS.map((n) => ({
      id: `largeur-${n}`, libelle: k('image_largeur_pct', { n }), presse: largeur === n, onClick: agir((c) => c.definirLargeurImage(n)),
    })),
    ...ALIGNEMENTS.map((a) => ({
      id: `align-${a.id}`, libelle: k(a.cle), presse: alignement === a.valeur, onClick: agir((c) => c.definirAlignementImage(a.valeur)),
    })),
    { id: 'legende', libelle: k('image_legende'), menu: 'dialog', onClick: (e) => { const ancre = e.currentTarget; setDialogue((d) => (d ? null : { ancre })); } },
  ];

  const surTouche = (e) => {
    if (dialogue) return;
    const liste = [...ref.current.querySelectorAll('button')];
    const i = liste.indexOf(document.activeElement);
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      onFermer();
      return;
    }
    if (i < 0) return;
    let n = -1;
    if (e.key === 'ArrowRight') n = (i + 1) % liste.length;
    else if (e.key === 'ArrowLeft') n = (i - 1 + liste.length) % liste.length;
    else if (e.key === 'Home') n = 0;
    else if (e.key === 'End') n = liste.length - 1;
    if (n < 0) return;
    e.preventDefault();
    setCourant(n);
    liste[n].focus();
  };

  const fermerDialogue = useCallback((rendre) => {
    setDialogue((d) => {
      if (rendre && d && d.ancre && d.ancre.focus) d.ancre.focus();
      return null;
    });
  }, []);

  return (
    <>
      <div
        className="fl-redac-bulle fl-redac-bulle-table"
        role="toolbar"
        aria-label={k('image_barre')}
        data-contextuel="image"
        ref={ref}
        onMouseDown={(e) => { if (e.target.closest && e.target.closest('button')) e.preventDefault(); }}
        onKeyDown={surTouche}
      >
        {boutons.map(({ id, libelle, presse, menu, onClick }, i) => (
          <button
            key={id}
            type="button"
            className="fl-redac-outil fl-redac-outil-mot"
            data-outil={id}
            {...(presse === undefined ? {} : { 'aria-pressed': presse ? 'true' : 'false' })}
            {...(menu ? { 'aria-haspopup': menu, 'aria-expanded': dialogue ? 'true' : 'false' } : {})}
            tabIndex={courant === i ? 0 : -1}
            onClick={onClick}
          >
            {libelle}
          </button>
        ))}
      </div>
      {dialogue && (
        <ChampLegende
          ancre={dialogue.ancre}
          valeur={legende}
          cleTitre="image_legende_titre"
          cleChamp="image_legende_champ"
          onAppliquer={(texte) => { agir((c) => c.definirLegendeImage(texte))(); fermerDialogue(true); }}
          onRetirer={() => { agir((c) => c.retirerLegendeImage())(); fermerDialogue(true); }}
          onFermer={fermerDialogue}
        />
      )}
    </>
  );
}
