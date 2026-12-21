import { useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { REFS_MAX, TYPES_LIEN, empreinteAbregee } from '../collab/lienSource';
import { useCandidatsSource } from './useCandidatsSource';
import './source.css';

const heure = (ts) => {
  if (typeof ts !== 'string') return '';
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? '' : d.toISOString().slice(11, 19);
};

const cleDe = (r) => `${r.t}:${r.id}`;

export default function SelecteurSource({ caseId, rect, existantes = [], onRelier, onFermer }) {
  const { t } = useTranslation();
  const k = (cle, o) => t(`liens.${cle}`, o);
  const ref = useRef(null);
  const champRef = useRef(null);
  const precedent = useRef(null);
  const id = useId();
  const [type, setType] = useState('evenement');
  const [requete, setRequete] = useState('');
  const [choix, setChoix] = useState(() => new Map());
  const candidats = useCandidatsSource({ caseId, type, requete, actif: true });
  const deja = new Set(existantes.map(cleDe));
  const max = Math.max(0, REFS_MAX - existantes.length);
  const complet = choix.size >= max;

  useLayoutEffect(() => {
    precedent.current = document.activeElement;
    return () => {
      const el = precedent.current;
      if (el && el.isConnected && typeof el.focus === 'function') el.focus({ preventScroll: true });
    };
  }, []);

  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    if (rect) {
      const hauteur = el.offsetHeight;
      let haut = rect.bottom + 6;
      if (haut + hauteur > window.innerHeight - 8) haut = Math.max(8, rect.top - hauteur - 6);
      el.style.top = `${haut}px`;
      el.style.left = `${Math.max(8, Math.min(rect.left, window.innerWidth - el.offsetWidth - 8))}px`;
    }
  }, [rect]);

  useLayoutEffect(() => {
    if (champRef.current) champRef.current.focus({ preventScroll: true });
  }, [type]);

  useEffect(() => {
    const touche = (e) => {
      if (e.key !== 'Escape') return;
      e.preventDefault();
      e.stopPropagation();
      onFermer();
    };
    const dehors = (e) => { if (ref.current && !ref.current.contains(e.target)) onFermer(); };
    document.addEventListener('keydown', touche, true);
    document.addEventListener('mousedown', dehors);
    return () => {
      document.removeEventListener('keydown', touche, true);
      document.removeEventListener('mousedown', dehors);
    };
  }, [onFermer]);

  const changerType = (suivant) => {
    setType(suivant);
    setRequete('');
  };

  const basculer = (item) => {
    setChoix((precedente) => {
      const suivante = new Map(precedente);
      const cle = cleDe(item.ref);
      if (suivante.has(cle)) suivante.delete(cle);
      else if (suivante.size < max) suivante.set(cle, item.ref);
      return suivante;
    });
  };

  const champId = `${id}-champ`;
  const panneauId = `${id}-panneau`;
  const message = (() => {
    if (candidats.statut === 'chargement') return { texte: k('chargement_candidats'), alerte: false };
    if (candidats.statut === 'erreur') return { texte: k('erreur_candidats'), alerte: true };
    if (candidats.statut === 'limite') return { texte: k('limite_candidats'), alerte: true };
    if (candidats.statut === 'vide') return { texte: type === 'evenement' && !requete.trim() ? k('vide_evenement') : k('vide'), alerte: false };
    if (candidats.statut === 'repos' && type !== 'evenement') return { texte: k('saisie_min'), alerte: false };
    if (candidats.partiel) return { texte: k('partiel'), alerte: false };
    return null;
  })();

  return (
    <div className="fl-source-selecteur" role="dialog" aria-label={k('selecteur_titre')} tabIndex={-1} ref={ref}>
      <div className="fl-source-onglets" role="tablist" aria-label={k('onglets')}>
        {TYPES_LIEN.map((tp) => (
          <button
            key={tp}
            type="button"
            role="tab"
            className="fl-source-onglet"
            aria-selected={type === tp ? 'true' : 'false'}
            aria-controls={panneauId}
            onClick={() => changerType(tp)}
          >
            {k(`onglet_${tp}`)}
          </button>
        ))}
      </div>
      <div id={panneauId} role="tabpanel">
        <label className="fl-source-label" htmlFor={champId}>{k(`champ_${type}`)}</label>
        <input
          id={champId}
          ref={champRef}
          type="text"
          className="fl-source-champ"
          autoComplete="off"
          maxLength={type === 'evenement' ? 256 : 128}
          value={requete}
          onChange={(e) => setRequete(e.target.value)}
        />
        {candidats.items.length > 0 && (
          <div className="fl-source-liste">
            {candidats.items.map((item) => {
              const cle = cleDe(item.ref);
              const dejaLie = deja.has(cle);
              const coche = dejaLie || choix.has(cle);
              const detail = item.ref.t === 'evenement' ? heure(item.ts) : (item.sha256 ? empreinteAbregee(item.sha256) : '');
              return (
                <label className="fl-source-item" key={cle}>
                  <input
                    type="checkbox"
                    className="fl-source-case"
                    aria-label={item.libelle}
                    checked={coche}
                    disabled={dejaLie || (!coche && complet)}
                    onChange={() => basculer(item)}
                  />
                  <span className="fl-source-item-libelle">{item.libelle}</span>
                  {detail && <span className="fl-source-item-mono">{detail}</span>}
                </label>
              );
            })}
          </div>
        )}
        {message && <p className="fl-source-message" role="status" data-alerte={message.alerte ? 'true' : 'false'}>{message.texte}</p>}
      </div>
      <div className="fl-source-pied">
        <span className="fl-source-compteur">{k('compteur', { count: choix.size, max })}</span>
        <span className="fl-source-pied-actions">
          <button type="button" className="fl-source-fiche-action fl-source-fiche-discret" onClick={onFermer}>{k('bouton_annuler')}</button>
          <button type="button" className="fl-source-fiche-action" disabled={choix.size === 0} onClick={() => onRelier([...choix.values()])}>{k('bouton_relier')}</button>
        </span>
      </div>
    </div>
  );
}
