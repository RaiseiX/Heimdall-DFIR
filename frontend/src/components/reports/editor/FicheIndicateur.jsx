import { useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { iocsAPI } from '../../../utils/api';
import { currentUser } from '../../../utils/auth';
import { neutraliserTexte, refanger } from '../../../lib/neutralisation';
import { RAISON_MAX, raisonValide } from '../collab/exceptionNeutralisation';
import './indicateur.css';

const TYPES = ['ip', 'domain', 'url', 'email'];
const DOSSIER = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const REL = 'noopener noreferrer nofollow';
const NON_SAISISSABLE = /[\u0000-\u001F\u007F-\u009F­͏؜ᅟᅠ឴឵᠎​-‏‪-‮⁠-⁤⁦-⁯ㅤ﻿ﾠ]+/g;

const DUREE_CACHE_MS = 60000;
const caches = new Map();

export function reinitialiserCacheIoc() {
  caches.clear();
}

function normaliser(type, valeur) {
  const texte = String(valeur === undefined || valeur === null ? '' : valeur).trim();
  if (type === 'url') {
    try {
      const u = new URL(texte);
      return `${u.protocol}//${u.host}${u.pathname === '/' && !texte.replace(/^[a-z][a-z0-9+.-]*:\/\/[^/]*/i, '') ? '' : u.pathname}${u.search}${u.hash}`;
    } catch {
      return texte.toLowerCase();
    }
  }
  return texte.toLowerCase();
}

const cleIoc = (type, valeur) => `${type}|${normaliser(type, valeur)}`;

const cleCache = (caseId) => {
  const u = currentUser();
  const id = u && u.id !== undefined && u.id !== null ? String(u.id) : '';
  return id ? `${id}|${caseId}` : null;
};

function chargerIocs(caseId) {
  const cle = cleCache(caseId);
  const existant = cle ? caches.get(cle) : null;
  if (existant && Date.now() - existant.depuis < DUREE_CACHE_MS) return existant.promesse;
  const promesse = Promise.resolve()
    .then(() => iocsAPI.list(caseId))
    .then((reponse) => {
      const data = reponse && reponse.data;
      const liste = Array.isArray(data) ? data : (data && Array.isArray(data.iocs) ? data.iocs : []);
      const cles = new Set();
      liste.forEach((i) => { if (i && typeof i.ioc_type === 'string') cles.add(cleIoc(i.ioc_type, i.value)); });
      return { cles, ok: true };
    })
    .catch(() => {
      const courant = cle ? caches.get(cle) : null;
      if (courant && courant.promesse === promesse) caches.delete(cle);
      return { cles: new Set(), ok: false };
    });
  if (cle) caches.set(cle, { promesse, depuis: Date.now() });
  return promesse;
}

export default function FicheIndicateur({ fiche, caseId, editable = false, onFermer, onPoser, onRetirer, onMessage }) {
  const { t } = useTranslation();
  const k = (cle, o) => t(`mentions.${cle}`, o);
  const ref = useRef(null);
  const champRef = useRef(null);
  const precedent = useRef(null);
  const id = useId();
  const { from, to, type, valeur, enCode, exception, rect } = fiche;
  const dossierValide = typeof caseId === 'string' && DOSSIER.test(caseId);
  const [mode, setMode] = useState('fiche');
  const [raison, setRaison] = useState('');
  const [tente, setTente] = useState(false);
  const [ioc, setIoc] = useState({ etat: 'attente' });
  const [ajout, setAjout] = useState(false);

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
    if (mode === 'raison' && champRef.current) champRef.current.focus({ preventScroll: true });
    else el.focus({ preventScroll: true });
  }, [rect, from, to, mode]);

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

  useEffect(() => {
    let actif = true;
    if (!dossierValide || !TYPES.includes(type)) {
      setIoc({ etat: 'inconnu' });
      return undefined;
    }
    setIoc({ etat: 'attente' });
    chargerIocs(caseId).then(({ cles, ok }) => {
      if (!actif) return;
      if (!ok) setIoc({ etat: 'inconnu' });
      else setIoc({ etat: cles.has(cleIoc(type, refanger(valeur))) ? 'connu' : 'absent' });
    });
    return () => { actif = false; };
  }, [caseId, dossierValide, type, valeur]);

  const pdf = exception ? valeur : neutraliserTexte(valeur);
  const typeConnu = TYPES.includes(type);
  const lienIoc = dossierValide ? `/cases/${encodeURIComponent(caseId)}/iocs` : null;
  const raisonNette = raison.trim();
  const invalide = tente && !raisonValide(raisonNette);

  const ajouter = async () => {
    if (ajout || !dossierValide) return;
    setAjout(true);
    try {
      await iocsAPI.create(caseId, { ioc_type: type, value: refanger(valeur), source: 'rapport' });
      const cache = caches.get(cleCache(caseId));
      if (cache) cache.promesse.then(({ cles }) => cles.add(cleIoc(type, refanger(valeur))));
      setIoc({ etat: 'connu' });
      if (onMessage) onMessage({ texte: k('ind_msg_ioc_ajoute') });
    } catch {
      if (onMessage) onMessage({ texte: k('ind_msg_ioc_erreur') });
    } finally {
      setAjout(false);
    }
  };

  const valider = () => {
    setTente(true);
    if (!raisonValide(raisonNette)) return;
    const ok = onPoser(valeur, raisonNette);
    if (onMessage) onMessage({ texte: ok ? k('ind_msg_exception_posee') : k('ind_msg_exception_refusee') });
    onFermer();
  };

  const retablir = () => {
    const ok = onRetirer();
    if (ok && onMessage) onMessage({ texte: k('ind_msg_exception_retiree') });
    onFermer();
  };

  const saisir = (e) => {
    setRaison(e.target.value.replace(NON_SAISISSABLE, ' ').slice(0, RAISON_MAX));
  };

  const touche = (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      valider();
    }
  };

  const raisonId = `${id}-raison`;
  const erreurId = `${id}-erreur`;

  return (
    <div className="fl-indicateur-fiche" role="dialog" aria-label={k('ind_fiche_titre', { valeur })} tabIndex={-1} ref={ref}>
      <div className="fl-indicateur-fiche-tete">
        <span className="fl-indicateur-fiche-valeur">{valeur}</span>
        {mode === 'fiche' && <span className="fl-indicateur-fiche-type">{typeConnu ? k(`ind_type_${type}`) : ''}</span>}
      </div>
      {mode === 'fiche' && (
        <>
          <div className="fl-indicateur-fiche-etiquette">{k('fiche_dans_pdf')}</div>
          <div className="fl-indicateur-fiche-valeur fl-indicateur-fiche-pdf">{pdf}</div>
          {exception && (
            <>
              <div className="fl-indicateur-fiche-etiquette">{k('ind_exception_raison')}</div>
              <p className="fl-indicateur-fiche-raison">{exception.raison}</p>
            </>
          )}
          <div className="fl-indicateur-fiche-actions">
            {ioc.etat === 'connu' && (
              <span className="fl-indicateur-fiche-texte">
                {k('ind_deja')}
                {lienIoc && (
                  <>
                    {' · '}
                    <a className="fl-indicateur-fiche-lien" href={lienIoc} target="_blank" rel={REL}>{k('ind_voir')}</a>
                  </>
                )}
              </span>
            )}
            {editable && dossierValide && typeConnu && (ioc.etat === 'absent' || ioc.etat === 'inconnu') && (
              <button type="button" className="fl-indicateur-fiche-action" disabled={ajout} onClick={ajouter}>
                {ajout ? k('ind_ajout_en_cours') : k('ind_ajouter')}
              </button>
            )}
            {editable && !enCode && !exception && (
              <button type="button" className="fl-indicateur-fiche-action" onClick={() => setMode('raison')}>{k('ind_exception_ouvrir')}</button>
            )}
            {editable && exception && (
              <button type="button" className="fl-indicateur-fiche-action" onClick={retablir}>{k('ind_exception_retablir')}</button>
            )}
          </div>
        </>
      )}
      {mode === 'raison' && editable && (
        <div className="fl-indicateur-fiche-formulaire">
          <label className="fl-indicateur-fiche-label" htmlFor={raisonId}>{k('ind_raison_label')}</label>
          <textarea
            id={raisonId}
            ref={champRef}
            className="fl-indicateur-fiche-champ"
            rows={2}
            maxLength={RAISON_MAX}
            value={raison}
            aria-invalid={invalide ? 'true' : 'false'}
            aria-describedby={invalide ? erreurId : undefined}
            onChange={saisir}
            onKeyDown={touche}
          />
          <div className="fl-indicateur-fiche-ligne">
            <span id={erreurId} className="fl-indicateur-fiche-erreur">{invalide ? k('ind_raison_erreur') : ''}</span>
            <span className="fl-indicateur-fiche-compteur">{k('ind_compteur', { n: raison.length })}</span>
          </div>
          <div className="fl-indicateur-fiche-actions fl-indicateur-fiche-actions-fin">
            <button type="button" className="fl-indicateur-fiche-action fl-indicateur-fiche-action-discrete" onClick={() => { setMode('fiche'); setRaison(''); setTente(false); }}>{k('ind_annuler')}</button>
            <button type="button" className="fl-indicateur-fiche-action" onClick={valider}>{k('ind_exception_valider')}</button>
          </div>
          <p className="fl-indicateur-fiche-note">{k('ind_exception_portee')}</p>
        </div>
      )}
    </div>
  );
}
