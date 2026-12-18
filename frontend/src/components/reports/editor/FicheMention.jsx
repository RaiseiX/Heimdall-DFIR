import { useEffect, useLayoutEffect, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { formaterMoment } from '../historique/formats';
import { TYPES_MENTION } from '../collab/mentionRapport';
import { lienMention } from './lienMention';
import { formePdf } from './resolutionMentions';
import { ValeurChemin } from './MenuMention';
import './mention.css';

const STATUTS = ['resolue', 'modifiee', 'supprimee', 'introuvable', 'hors_dossier', 'en_attente'];
const REL = 'noopener noreferrer nofollow';

export default function FicheMention({ fiche, onFermer, onRemplacer, peutRemplacer = true }) {
  const { t, i18n } = useTranslation();
  const k = (cle, o) => t(`mentions.${cle}`, o);
  const ref = useRef(null);
  const { attrs, resolution, verifieLe, rect, caseId } = fiche;
  const statut = resolution && STATUTS.includes(resolution.statut) ? resolution.statut : null;
  const horsDossier = statut === 'hors_dossier';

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
    el.focus({ preventScroll: true });
  }, [rect, fiche]);

  useEffect(() => {
    const touche = (e) => { if (e.key === 'Escape') onFermer(); };
    const dehors = (e) => { if (ref.current && !ref.current.contains(e.target)) onFermer(); };
    document.addEventListener('keydown', touche);
    document.addEventListener('mousedown', dehors);
    return () => {
      document.removeEventListener('keydown', touche);
      document.removeEventListener('mousedown', dehors);
    };
  }, [onFermer]);

  const lien = horsDossier ? null : lienMention(caseId, attrs);
  const pdf = horsDossier ? k('fiche_pdf_hors_dossier') : formePdf(attrs.type, attrs.libelle);
  const chemin = attrs.type === 'chemin';
  const moment = verifieLe && statut !== 'en_attente' ? formaterMoment(verifieLe, i18n.language) : '';
  const actuel = resolution && resolution.actuel && typeof resolution.actuel === 'object' ? resolution.actuel : null;
  const afficherEmpreintes = attrs.type === 'preuve' && statut === 'modifiee' && attrs.empreinte && actuel && actuel.empreinte;
  const nonVerifiable = resolution && resolution.empreinte_etat === 'non_verifiable';

  return (
    <div className="fl-mention-fiche" role="dialog" aria-label={k('fiche_titre')} tabIndex={-1} ref={ref}>
      {!horsDossier && chemin && (
        <p className="fl-mention-fiche-libelle fl-mention-fiche-libelle-chemin" title={attrs.libelle}>
          <ValeurChemin libelle={attrs.libelle} />
        </p>
      )}
      {!horsDossier && !chemin && <p className="fl-mention-fiche-libelle">{attrs.libelle}</p>}
      {horsDossier && <p className="fl-mention-fiche-note">{k('fiche_hors_dossier')}</p>}
      <dl className="fl-mention-fiche-champs">
        <dt>{k('fiche_type')}</dt>
        <dd>{TYPES_MENTION.includes(attrs.type) ? k(`type_${attrs.type}`) : ''}</dd>
        <dt>{k('fiche_etat')}</dt>
        <dd>{k(`etat_${statut || 'inconnue'}`)}</dd>
        {moment && (
          <>
            <dt>{k(chemin ? 'fiche_indexe_le' : 'fiche_verifie_le')}</dt>
            <dd>{moment}</dd>
          </>
        )}
        <dt>{k('fiche_dans_pdf')}</dt>
        <dd className="fl-mention-fiche-mono">{pdf}</dd>
        {afficherEmpreintes && (
          <>
            <dt>{k('fiche_empreinte_inseree')}</dt>
            <dd className="fl-mention-fiche-mono">{attrs.empreinte}</dd>
            <dt>{k('fiche_empreinte_actuelle')}</dt>
            <dd className="fl-mention-fiche-mono">{actuel.empreinte}</dd>
          </>
        )}
      </dl>
      {nonVerifiable && <p className="fl-mention-fiche-note">{k('fiche_empreinte_non_verifiable')}</p>}
      <div className="fl-mention-fiche-actions">
        {lien && (
          <a className="fl-mention-fiche-action" href={lien} target="_blank" rel={REL} title={k('fiche_astuce')}>{k('fiche_ouvrir')}</a>
        )}
        {peutRemplacer && (
          <button type="button" className="fl-mention-fiche-action" onClick={() => onRemplacer(fiche)}>{k('fiche_remplacer')}</button>
        )}
        <button type="button" className="fl-mention-fiche-action" onClick={onFermer}>{k('fiche_fermer')}</button>
      </div>
    </div>
  );
}
