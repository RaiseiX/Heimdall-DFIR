import { useLayoutEffect, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { FILTRES } from './useRechercheMentions';
import './mention.css';

export const idOptionMention = (base, i) => `${base}-option-${i}`;

function valeurMarquee(libelle, requete) {
  const q = typeof requete === 'string' ? requete.trim() : '';
  if (!q) return libelle;
  const i = libelle.toLowerCase().indexOf(q.toLowerCase());
  if (i < 0) return libelle;
  return (
    <>
      {libelle.slice(0, i)}
      <strong>{libelle.slice(i, i + q.length)}</strong>
      {libelle.slice(i + q.length)}
    </>
  );
}

export default function MenuMention({ id, statut, items, index, rect, requete, filtre, partiel = [], indisponible = [], peutSuite, onFiltre, onChoisir, onSuite }) {
  const { t } = useTranslation();
  const k = (cle, o) => t(`mentions.${cle}`, o);
  const ref = useRef(null);

  useLayoutEffect(() => {
    const el = ref.current;
    if (!el || !rect) return;
    const hauteur = el.offsetHeight;
    let haut = rect.bottom + 6;
    if (haut + hauteur > window.innerHeight - 8) haut = Math.max(8, rect.top - hauteur - 6);
    el.style.top = `${haut}px`;
    el.style.left = `${Math.max(8, Math.min(rect.left, window.innerWidth - el.offsetWidth - 8))}px`;
  }, [rect, items.length, statut]);

  useLayoutEffect(() => {
    const actif = ref.current && ref.current.querySelector('[aria-selected="true"]');
    if (actif && actif.scrollIntoView) actif.scrollIntoView({ block: 'nearest' });
  }, [index]);

  const typeDe = (item) => {
    if (item.type === 'preuve' && item.empreinte) {
      return k('preuve_sha256', { debut: item.empreinte.slice(0, 4), fin: item.empreinte.slice(-4) });
    }
    return k(`type_${item.type}`);
  };

  const liste = statut === 'ok' && items.length > 0;
  const messages = { repos: 'saisir', chargement: 'chargement', vide: 'vide', erreur: 'erreur', limite: 'limite' };
  const message = liste ? k('resultats', { count: items.length }) : k(messages[statut] || 'saisir');
  const types = (valeurs) => valeurs.map((v) => k(`type_${v}`)).join(', ');

  return (
    <div className="fl-mention-menu" ref={ref} onMouseDown={(e) => e.preventDefault()}>
      <div className="fl-mention-filtres" role="group" aria-label={k('filtres_titre')}>
        {FILTRES.map((f) => (
          <button
            key={f}
            type="button"
            tabIndex={-1}
            className="fl-mention-filtre"
            aria-pressed={f === filtre ? 'true' : 'false'}
            onClick={() => onFiltre(f)}
          >
            {k(`filtre_${f}`)}
          </button>
        ))}
      </div>
      {liste ? (
        <ul className="fl-mention-liste" role="listbox" id={id} aria-label={k('menu_titre')}>
          {items.map((item, i) => (
            <li
              key={`${item.type}:${item.id}`}
              id={idOptionMention(id, i)}
              role="option"
              aria-selected={i === index ? 'true' : 'false'}
              className="fl-mention-option"
              onClick={() => onChoisir(item)}
            >
              <span className="fl-mention-valeur">{valeurMarquee(item.libelle, requete)}</span>
              <span className="fl-mention-type">{typeDe(item)}</span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="fl-mention-etat">{message}</p>
      )}
      {peutSuite && (
        <button type="button" tabIndex={-1} className="fl-mention-suite" onClick={onSuite}>{k('suite')}</button>
      )}
      <div className="fl-mention-pied">
        {liste && <span>{message}</span>}
        {partiel.length > 0 && <span>{k('partiel', { types: types(partiel) })}</span>}
        {indisponible.length > 0 && <span>{k('indisponible', { types: types(indisponible) })}</span>}
        <span className="fl-mention-raccourcis">
          <span>{k('raccourci_choisir')}</span>
          <span>{k('raccourci_inserer')}</span>
          <span>{k('raccourci_filtrer')}</span>
          <span>{k('raccourci_fermer')}</span>
        </span>
      </div>
      <span className="sr-only" role="status">{message}</span>
    </div>
  );
}
