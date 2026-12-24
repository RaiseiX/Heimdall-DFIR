import { useEffect, useReducer, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { SECTIONS_EDITEUR } from './sections';
import { REPORT_KEYS, TEMPLATE_KEYS } from '../sections/customSections';
import { useSectionLabel } from '../sections/sectionTitles';
import { nomSur, teinteSure } from './curseur';

const KNOWN = new Set([...SECTIONS_EDITEUR, ...REPORT_KEYS, ...TEMPLATE_KEYS]);

export function lireAutres(awareness) {
  if (!awareness) return [];
  const moi = awareness.clientID;
  const vus = new Map();
  awareness.getStates().forEach((etat, clientId) => {
    if (clientId === moi || !etat || !etat.user) return;
    const { id } = etat.user;
    const nom = nomSur(etat.user);
    if ((typeof id !== 'string' && typeof id !== 'number') || !nom) return;
    const cle = String(id);
    if (vus.has(cle)) return;
    vus.set(cle, {
      id: cle,
      nom,
      teinte: teinteSure(etat.user),
      section: KNOWN.has(etat.section) ? etat.section : null,
    });
  });
  return [...vus.values()];
}

const TEXTES_BLOCAGE = { taille: 'taille_texte', quota: 'quota_texte', historique: 'historique_texte' };

export default function BarrePresence({ doc, autres = [], etat, obsolete = false, blocage = null, message = null, onRetry }) {
  const { t } = useTranslation();
  const k = (cle, o) => t(`casedetail.redaction.editeur.${cle}`, o);
  const sectionLabel = useSectionLabel();
  const [, maj] = useReducer((n) => n + 1, 0);
  const derniere = useRef(Date.now());

  useEffect(() => {
    if (!doc) return undefined;
    const surMaj = () => { derniere.current = Date.now(); maj(); };
    doc.on('update', surMaj);
    return () => { doc.off('update', surMaj); };
  }, [doc]);

  useEffect(() => {
    if (etat === 'synchro') derniere.current = Date.now();
  }, [etat]);

  const tictac = etat === 'synchro' && !obsolete && !blocage && !message;
  useEffect(() => {
    if (!tictac) return undefined;
    const id = setInterval(maj, 1000);
    return () => clearInterval(id);
  }, [tictac]);

  let texte;
  let alerte = false;
  if (obsolete) {
    texte = k('statut_obsolete');
    alerte = true;
  } else if (blocage) {
    texte = k('statut_bloque');
    alerte = true;
  } else if (message) {
    texte = message.texte;
  } else if (etat === 'hors_ligne') {
    texte = k('statut_hors_ligne');
    alerte = true;
  } else if (etat === 'connexion') {
    texte = k('statut_connexion');
  } else {
    const s = Math.max(0, Math.round((Date.now() - derniere.current) / 1000));
    texte = s < 60 ? k('enregistre_s', { n: s }) : k('enregistre_min', { n: Math.floor(s / 60) });
  }

  return (
    <>
      <div className="fl-redac-presence-barre">
        <div className="fl-redac-presence" role="group" aria-label={k('presence')}>
          {autres.map((m) => (
            <span key={m.id} className={`fl-redac-presence-membre fl-teinte-${m.teinte}`} data-presence={m.id}>
              <span className="fl-redac-presence-initiale" aria-hidden="true">{[...m.nom][0].toUpperCase()}</span>
              <span className="fl-redac-presence-nom">{m.nom}</span>
              {m.section && <span className="fl-redac-presence-section">{sectionLabel(m.section)}</span>}
            </span>
          ))}
        </div>
        <span className="fl-redac-espace" />
        <p className={`fl-redac-statut ${alerte ? 'fl-redac-statut-alerte' : ''}`}>
          <span>{texte}</span>
          {!obsolete && !blocage && message && message.annuler && (
            <button type="button" className="fl-redac-action" onClick={message.annuler}>{k('ia_annuler')}</button>
          )}
        </p>
        <span className="sr-only" role="status">{message ? message.texte : ''}</span>
      </div>
      {obsolete && (
        <div className="fl-redac-bandeau" role="status">
          <p>{k('obsolete_texte')}</p>
          <button type="button" className="fl-redac-action fl-redac-action-bandeau" onClick={() => window.location.reload()}>{k('recharger')}</button>
        </div>
      )}
      {!obsolete && blocage && (
        <div className="fl-redac-bandeau" role="alert">
          <p>{k(TEXTES_BLOCAGE[blocage] || 'refus_texte')}</p>
          {blocage === 'historique' && (
            <button type="button" className="fl-redac-action fl-redac-action-bandeau" onClick={onRetry}>{k('historique_reessayer')}</button>
          )}
          {blocage !== 'quota' && blocage !== 'historique' && (
            <button type="button" className="fl-redac-action fl-redac-action-bandeau" onClick={() => window.location.reload()}>{k('recharger')}</button>
          )}
        </div>
      )}
      {!obsolete && !blocage && etat === 'hors_ligne' && (
        <div className="fl-redac-bandeau" role="status">
          <p>{k('bandeau_hors_ligne')}</p>
          <button type="button" className="fl-redac-action fl-redac-action-bandeau" onClick={onRetry}>{k('reessayer')}</button>
        </div>
      )}
    </>
  );
}
