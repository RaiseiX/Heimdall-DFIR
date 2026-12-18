import { useLayoutEffect, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { FILTRES } from './useRechercheMentions';
import './mention.css';

export const idOptionMention = (base, i) => `${base}-option-${i}`;

const CHEMIN_COURT_MAX = 44;
const CHEMIN_FIN = 28;

function segmentsMarques(texte, requete) {
  const q = typeof requete === 'string' ? requete.trim() : '';
  const i = q ? texte.toLowerCase().indexOf(q.toLowerCase()) : -1;
  if (i < 0) return [{ texte, fort: false }];
  const fin = i + q.length;
  return [
    { texte: texte.slice(0, i), fort: false },
    { texte: texte.slice(i, fin), fort: true },
    { texte: texte.slice(fin), fort: false },
  ].filter((s) => s.texte);
}

function rendreSegments(segments, decalage = 0, longueur = Infinity) {
  const sortie = [];
  let pos = 0;
  for (const s of segments) {
    const a = Math.max(decalage, pos);
    const b = Math.min(decalage + longueur, pos + s.texte.length);
    if (b > a) {
      const morceau = s.texte.slice(a - pos, b - pos);
      sortie.push(s.fort ? <strong key={a}>{morceau}</strong> : morceau);
    }
    pos += s.texte.length;
  }
  return sortie;
}

function valeurMarquee(libelle, requete) {
  return rendreSegments(segmentsMarques(libelle, requete));
}

export function pointDeCoupe(texte) {
  if (texte.length <= CHEMIN_COURT_MAX) return null;
  let c = texte.length - CHEMIN_FIN;
  const code = texte.charCodeAt(c);
  if (code >= 0xdc00 && code <= 0xdfff) c -= 1;
  return c;
}

export function ValeurChemin({ libelle, requete }) {
  const segments = segmentsMarques(libelle, requete);
  const c = pointDeCoupe(libelle);
  if (c === null) return <>{rendreSegments(segments)}</>;
  return (
    <>
      <span className="fl-mention-valeur-debut">{rendreSegments(segments, 0, c)}</span>
      <span className="fl-mention-valeur-fin">{rendreSegments(segments, c)}</span>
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
  const messages = { repos: filtre === 'fichiers' ? 'saisir_fichiers' : 'saisir', chargement: 'chargement', vide: 'vide', erreur: 'erreur', limite: 'limite', indisponible: 'chemins_en_construction' };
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
              {item.type === 'chemin' ? (
                <span className="fl-mention-valeur fl-mention-valeur-chemin" title={item.libelle}>
                  <ValeurChemin libelle={item.libelle} requete={requete} />
                </span>
              ) : (
                <span className="fl-mention-valeur">{valeurMarquee(item.libelle, requete)}</span>
              )}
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
