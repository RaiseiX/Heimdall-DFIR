import { useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { reportsAPI } from '../../../utils/api';
import { blocValide } from '../collab/blocSource';
import { useCandidatsBloc } from './useCandidatsBloc';
import './blocs.css';

function codeErreur(e) {
  const r = e && e.response ? e.response : null;
  const code = r && r.data && typeof r.data.code === 'string' ? r.data.code : '';
  if (code === 'bloc_hors_dossier' || code === 'bloc_fige_invalide') return code;
  if (r && r.status === 429) return 'limite';
  if (r && r.status === 404) return 'bloc_hors_dossier';
  return 'insertion';
}

const FOCALISABLES = 'button:not(:disabled), input:not(:disabled)';

export default function DialogueBloc({ caseId, type, onInserer, onFermer }) {
  const { t } = useTranslation();
  const k = (cle, o) => t(`casedetail.redaction.blocs.${cle}`, o);
  const id = useId();
  const ref = useRef(null);
  const champRef = useRef(null);
  const precedent = useRef(null);
  const [requete, setRequete] = useState('');
  const [choix, setChoix] = useState(null);
  const [occupe, setOccupe] = useState(false);
  const [erreur, setErreur] = useState(null);
  const [essai, setEssai] = useState(0);
  const candidats = useCandidatsBloc({ caseId, type, requete, actif: essai % 2 === 0 });
  const { statut, items, partiel } = candidats;
  const titreId = `${id}-titre`;
  const listeId = `${id}-liste`;
  const element = choix ? items.find((i) => i.cle === choix && !i.desactive) : null;
  const optionId = (i) => `${id}-option-${i}`;

  useEffect(() => {
    if (essai % 2 === 1) setEssai((n) => n + 1);
  }, [essai]);

  useLayoutEffect(() => {
    precedent.current = document.activeElement;
    if (champRef.current) champRef.current.focus({ preventScroll: true });
    return () => {
      const el = precedent.current;
      if (el && el.isConnected && typeof el.focus === 'function') el.focus({ preventScroll: true });
    };
  }, []);

  useEffect(() => {
    const surTouche = (e) => {
      if (e.key !== 'Escape') return;
      e.preventDefault();
      e.stopPropagation();
      onFermer();
    };
    document.addEventListener('keydown', surTouche, true);
    return () => document.removeEventListener('keydown', surTouche, true);
  }, [onFermer]);

  const inserer = async () => {
    if (!element || occupe) return;
    setOccupe(true);
    setErreur(null);
    try {
      const { data } = await reportsAPI.figerBloc(caseId, element.demande);
      if (!blocValide(data) || data.type !== element.demande.type) throw new Error('bloc');
      onInserer(data);
    } catch (e) {
      setErreur(codeErreur(e));
      setOccupe(false);
    }
  };

  const deplacer = (sens) => {
    const actifs = items.filter((i) => !i.desactive);
    if (actifs.length === 0) return;
    const i = actifs.findIndex((a) => a.cle === choix);
    const suivant = i < 0 ? (sens > 0 ? 0 : actifs.length - 1) : (i + sens + actifs.length) % actifs.length;
    setChoix(actifs[suivant].cle);
  };

  const surTouche = (e) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      deplacer(1);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      deplacer(-1);
    } else if (e.key === 'Enter' && e.target === champRef.current) {
      e.preventDefault();
      inserer();
    } else if (e.key === 'Tab') {
      const liste = [...ref.current.querySelectorAll(FOCALISABLES)];
      if (liste.length === 0) return;
      const premier = liste[0];
      const dernier = liste[liste.length - 1];
      if (e.shiftKey && document.activeElement === premier) {
        e.preventDefault();
        dernier.focus();
      } else if (!e.shiftKey && document.activeElement === dernier) {
        e.preventDefault();
        premier.focus();
      }
    }
  };

  let message = null;
  if (statut === 'repos' && (type === 'ioc' || type === 'preuve')) message = { texte: k('saisie_min') };
  else if (statut === 'chargement') message = { texte: k('chargement') };
  else if (statut === 'vide') message = { texte: type === 'evenement' && requete.trim() === '' ? k('vide_evenement') : k(type === 'technique' ? 'vide_technique' : type === 'carnet' ? 'vide_carnet' : 'vide') };
  else if (statut === 'limite') message = { texte: k('limite') };
  else if (statut === 'erreur' || statut === 'indisponible') message = { texte: k('erreur'), alerte: true, reessayer: true };
  else if (partiel) message = { texte: k('partiel') };

  const annonce = statut === 'ok' && items.length ? k('resultats', { count: items.length }) : '';
  const actif = items.findIndex((i) => i.cle === choix && !i.desactive);

  return (
    <div className="fl-bloc-dialogue" role="dialog" aria-modal="true" aria-labelledby={titreId} ref={ref} onKeyDown={surTouche}>
      <div className="fl-bloc-dialogue-entete">
        <h2 className="fl-bloc-dialogue-titre" id={titreId}>{k(`picker_titre_${type}`)}</h2>
        <button type="button" className="fl-redac-action" onClick={onFermer}>{k('fermer')}</button>
      </div>
      <input
        ref={champRef}
        type="text"
        className="fl-bloc-dialogue-champ"
        role="combobox"
        aria-label={k(`recherche_${type}`)}
        aria-expanded={items.length > 0 ? 'true' : 'false'}
        aria-controls={items.length > 0 ? listeId : undefined}
        aria-activedescendant={actif >= 0 ? optionId(actif) : undefined}
        autoComplete="off"
        maxLength={type === 'evenement' ? 256 : 128}
        value={requete}
        onChange={(e) => { setRequete(e.target.value); setChoix(null); setErreur(null); }}
      />
      {items.length > 0 && (
        <ul className="fl-bloc-dialogue-liste" id={listeId} role="listbox" aria-label={k('liste')}>
          {items.map((item, i) => (
            <li
              key={item.cle}
              id={optionId(i)}
              role="option"
              className="fl-bloc-dialogue-option"
              aria-selected={item.cle === choix && !item.desactive ? 'true' : 'false'}
              aria-disabled={item.desactive ? 'true' : undefined}
              onClick={() => { if (!item.desactive) setChoix(item.cle); }}
            >
              <span className={item.mono ? 'fl-bloc-mono fl-bloc-dialogue-libelle' : 'fl-bloc-dialogue-libelle'}>{item.libelle}</span>
              <span className="fl-bloc-dialogue-detail">{item.desactive && item.raison ? k(`carnet_raison_${item.raison}`) : item.detail}</span>
            </li>
          ))}
        </ul>
      )}
      {message && (
        <p className={message.alerte ? 'fl-bloc-dialogue-message fl-bloc-erreur' : 'fl-bloc-dialogue-message'} role={message.alerte ? 'alert' : 'status'}>
          {message.texte}
          {message.reessayer && (
            <>
              {' '}
              <button type="button" className="fl-redac-action" onClick={() => setEssai((n) => n + 1)}>{k('reessayer')}</button>
            </>
          )}
        </p>
      )}
      {erreur && <p className="fl-bloc-dialogue-message fl-bloc-erreur" role="alert">{k(erreur === 'insertion' ? 'err_insertion' : `err_${erreur}`)}</p>}
      <p className="fl-bloc-dialogue-pied">{k('pied')}</p>
      <span className="sr-only" role="status">{annonce}</span>
      <div className="fl-bloc-dialogue-actions">
        <button type="button" className="fl-redac-action" onClick={onFermer}>{k('annuler')}</button>
        <button type="button" className="fl-redac-action" disabled={!element || occupe} onClick={inserer}>{occupe ? k('insertion') : k(`bouton_${type}`)}</button>
      </div>
    </div>
  );
}
