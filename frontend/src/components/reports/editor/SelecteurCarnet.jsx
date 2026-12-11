import { useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { notebookAPI } from '../../../utils/api';
import { decouperEntrees, preparerEntree } from '../reportWriting';

function extrait(texte) {
  const lignes = texte.split('\n').filter((l) => l.trim() && !l.startsWith('## '));
  return lignes.slice(0, 2).join(' ').slice(0, 160);
}

export default function SelecteurCarnet({ caseId, ancre = null, onChoisir, onAnnuler }) {
  const { t } = useTranslation();
  const k = (cle) => t(`casedetail.redaction.editeur.${cle}`);
  const kr = (cle) => t(`casedetail.redaction.${cle}`);
  const id = useId();
  const ref = useRef(null);
  const [contenu, setContenu] = useState(null);
  const [erreur, setErreur] = useState(false);

  useEffect(() => {
    let annule = false;
    (async () => {
      try {
        const r = await notebookAPI.get(caseId);
        if (!annule) setContenu(r.data?.content || '');
      } catch {
        if (!annule) setErreur(true);
      }
    })();
    return () => { annule = true; };
  }, [caseId]);

  const entrees = useMemo(() => decouperEntrees(contenu), [contenu]);

  useEffect(() => {
    const premier = ref.current && ref.current.querySelector('button');
    if (premier) premier.focus();
  }, [entrees.length, erreur, contenu]);

  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const r = ancre && ancre.getBoundingClientRect ? ancre.getBoundingClientRect() : null;
    el.style.top = `${r ? r.bottom + 8 : Math.round(window.innerHeight * 0.2)}px`;
    el.style.left = `${Math.max(8, Math.min(r ? r.left : (window.innerWidth - el.offsetWidth) / 2, window.innerWidth - el.offsetWidth - 8))}px`;
  }, [ancre]);

  useEffect(() => {
    const dehors = (e) => {
      if (ref.current && ref.current.contains(e.target)) return;
      if (ancre && ancre.contains && ancre.contains(e.target)) return;
      onAnnuler();
    };
    document.addEventListener('mousedown', dehors);
    return () => document.removeEventListener('mousedown', dehors);
  }, [ancre, onAnnuler]);

  const surTouche = (e) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      onAnnuler();
      return;
    }
    const boutons = [...ref.current.querySelectorAll('button[data-entree]')];
    const i = boutons.indexOf(document.activeElement);
    if (i < 0) return;
    let n = -1;
    if (e.key === 'ArrowDown') n = (i + 1) % boutons.length;
    else if (e.key === 'ArrowUp') n = (i - 1 + boutons.length) % boutons.length;
    else if (e.key === 'Home') n = 0;
    else if (e.key === 'End') n = boutons.length - 1;
    if (n < 0) return;
    e.preventDefault();
    boutons[n].focus();
  };

  return (
    <div className="fl-redac-dialogue fl-redac-selecteur" role="dialog" aria-label={k('selecteur_titre')} ref={ref} onKeyDown={surTouche}>
      <p className="fl-redac-dialogue-titre" id={`${id}-titre`}>{k('selecteur_titre')}</p>
      {erreur && <p className="fl-redac-dialogue-erreur" role="alert">{k('selecteur_erreur')}</p>}
      {!erreur && contenu === null && <p className="fl-redac-dialogue-aide" role="status">{kr('carnet_chargement')}</p>}
      {!erreur && contenu !== null && entrees.length === 0 && <p className="fl-redac-dialogue-aide">{k('selecteur_vide')}</p>}
      {entrees.length > 0 && (
        <ul className="fl-redac-selecteur-liste" aria-label={k('selecteur_liste')}>
          {entrees.map((e) => (
            <li key={e.id}>
              <button type="button" className="fl-redac-selecteur-entree" data-entree={e.id} onClick={() => onChoisir(preparerEntree(e.texte))}>
                <span className="fl-redac-selecteur-titre">{e.titre || kr('entree_sans_titre')}</span>
                <span className="fl-redac-selecteur-extrait">{extrait(e.texte)}</span>
              </button>
            </li>
          ))}
        </ul>
      )}
      <div className="fl-redac-dialogue-actions">
        <button type="button" className="fl-redac-action" onClick={onAnnuler}>{k('annuler')}</button>
      </div>
    </div>
  );
}
