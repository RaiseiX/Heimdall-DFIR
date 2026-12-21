import { useEffect, useLayoutEffect, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { empreinteAbregee, horodatageUtc, refValide } from '../collab/lienSource';
import { cheminSource } from './cheminSource';
import './source.css';

const REL = 'noopener noreferrer nofollow';
const OUVRABLES = ['a_jour', 'a_reverifier', 'deplacee'];
const ID_EVENEMENT = /^[1-9]\d{0,18}$/;
const HEX16 = /^[0-9a-f]{16}$/;
const CHANGEMENTS = ['empreinte'];

function heureDe(iso, langue) {
  if (typeof iso !== 'string') return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  return d.toLocaleTimeString(langue, { hour: '2-digit', minute: '2-digit' });
}

function courantePour(ref, actuel) {
  if (!actuel || typeof actuel.v !== 'string' || !HEX16.test(actuel.v)) return null;
  const id = ref.t === 'evenement' && typeof actuel.id === 'string' && ID_EVENEMENT.test(actuel.id) ? actuel.id : ref.id;
  const courante = { ...ref, id, v: actuel.v };
  return refValide(courante) ? courante : null;
}

export default function FicheLien({ fiche, caseId, editable = false, lire, etat, onFermer, onMarquerVerifie, onAjouter, onRetirerLien, onRetirerRef }) {
  const { t, i18n } = useTranslation();
  const k = (cle, o) => t(`liens.${cle}`, o);
  const ref = useRef(null);
  const precedent = useRef(null);
  const { refs, rect } = fiche;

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
  }, [rect, refs]);

  useLayoutEffect(() => {
    if (ref.current) ref.current.focus({ preventScroll: true });
  }, []);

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

  const entrees = refs.map((r) => lire(r));
  const premiere = entrees.find((e) => e && e.verifieLe);
  const heure = premiere ? heureDe(premiere.verifieLe, i18n.language) : '';
  const titre = heure ? k('fiche_titre_verifie', { heure }) : k('fiche_titre');
  const erreur = etat && etat.erreur;

  const detail = (r, resolution) => {
    const actuel = resolution && resolution.actuel && OUVRABLES.includes(resolution.statut) ? resolution.actuel : null;
    if (!actuel) return '';
    if (r.t === 'evenement') return horodatageUtc(actuel.ts);
    if (r.t === 'preuve') {
      const sha = typeof actuel.sha256 === 'string' && actuel.sha256 ? actuel.sha256 : r.h;
      return sha ? k('empreinte', { valeur: empreinteAbregee(sha) }) : k('empreinte_absente');
    }
    return '';
  };

  const libelleDe = (r, resolution) => {
    const actuel = resolution && resolution.actuel ? resolution.actuel : null;
    if (actuel && typeof actuel.libelle === 'string' && actuel.libelle && OUVRABLES.includes(resolution.statut)) return actuel.libelle;
    return `${k(`type_${r.t}`)} ${r.t === 'evenement' ? r.id : r.id.slice(0, 8)}`;
  };

  const note = (resolution) => {
    if (!resolution) return '';
    const { statut, changements } = resolution;
    if (statut === 'a_reverifier' && Array.isArray(changements) && changements.length) {
      const liste = changements.map((c) => (CHANGEMENTS.includes(c) ? k(`changement_${c}`) : String(c))).join(', ');
      return k('modifie_depuis', { liste });
    }
    if (statut === 'deplacee') return k('note_deplacee');
    if (statut === 'supprimee') return k('note_supprimee');
    if (statut === 'introuvable') return k('note_introuvable');
    return '';
  };

  return (
    <div className="fl-source-fiche" role="dialog" aria-label={k('fiche_titre')} tabIndex={-1} ref={ref}>
      <div className="fl-source-fiche-titre">{titre}</div>
      {erreur && (
        <p className="fl-source-fiche-etat" role="status">{erreur === 'limite' ? k('erreur_limite') : k('erreur_indisponible')}</p>
      )}
      <div className="fl-source-fiche-liste">
        {refs.map((r, i) => {
          const entree = entrees[i];
          const resolution = entree ? (entree.resolution.statut === 'hors_dossier' ? { statut: 'introuvable' } : entree.resolution) : null;
          const statut = resolution ? resolution.statut : (erreur ? 'inconnu' : (etat && etat.chargement ? 'en_cours' : 'inconnu'));
          const actuel = resolution && resolution.actuel ? resolution.actuel : null;
          const chemin = resolution && OUVRABLES.includes(statut) ? cheminSource(caseId, r, actuel) : null;
          const courante = resolution && (statut === 'a_reverifier' || statut === 'deplacee') ? courantePour(r, actuel) : null;
          const ligne = detail(r, resolution);
          const texteNote = note(resolution);
          return (
            <div className="fl-source-fiche-source" key={`${r.t}:${r.id}`} data-statut={statut}>
              <div className="fl-source-fiche-ligne">
                <span className="fl-source-fiche-libelle">{libelleDe(r, resolution)}</span>
                <span className="fl-source-fiche-statut">{k(`statut_${statut}`)}</span>
              </div>
              {ligne && <div className="fl-source-fiche-mono">{ligne}</div>}
              {!resolution && !erreur && !(etat && etat.chargement) && <div className="fl-source-fiche-note">{k('non_verifie')}</div>}
              {texteNote && <div className="fl-source-fiche-note">{texteNote}</div>}
              <div className="fl-source-fiche-actions">
                {chemin && (
                  <a className="fl-source-fiche-action" href={chemin} target="_blank" rel={REL}>{k(`ouvrir_${r.t}`)}</a>
                )}
                {editable && courante && (
                  <button type="button" className="fl-source-fiche-action" onClick={() => onMarquerVerifie(r, courante)}>{k('marquer_verifie')}</button>
                )}
                {editable && refs.length > 1 && (
                  <button type="button" className="fl-source-fiche-action fl-source-fiche-discret" onClick={() => onRetirerRef(r)}>{k('retirer')}</button>
                )}
              </div>
            </div>
          );
        })}
      </div>
      {editable && (
        <div className="fl-source-fiche-pied">
          <button type="button" className="fl-source-fiche-action" onClick={onAjouter}>{k('ajouter')}</button>
          <button type="button" className="fl-source-fiche-action fl-source-fiche-discret" onClick={onRetirerLien}>{k('retirer_lien')}</button>
        </div>
      )}
    </div>
  );
}
