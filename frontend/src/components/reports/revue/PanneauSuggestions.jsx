import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useSectionLabel } from '../sections/sectionTitles';
import { TOUT_DECIDER_MAX } from './useSuggestions';
import './revue.css';

function Ligne({ suggestion, occupe, k, kr, onVoir, onDecider }) {
  const sectionLabel = useSectionLabel();
  const { auteurAffiche: auteur } = suggestion;
  let nom = k('auteur_autre');
  if (auteur.role === 'moi') nom = k('auteur_vous');
  else if (auteur.role === 'nom') nom = auteur.nom;
  return (
    <li className="fl-revue-ligne" data-suggestion-id={suggestion.id}>
      <span className="fl-revue-meta">{`${k(`type_${suggestion.type}`)} · ${nom} · ${sectionLabel(suggestion.section)}`}</span>
      <span className={suggestion.type === 'retrait' ? 'fl-revue-extrait fl-revue-extrait-retrait' : 'fl-revue-extrait fl-revue-extrait-ajout'}>{k('extrait', { extrait: suggestion.extrait })}</span>
      {suggestion.ambigue && <span className="fl-revue-meta">{k('ambigue')}</span>}
      <span className="fl-revue-actions">
        {suggestion.peut && <button type="button" className="fl-redac-action" disabled={occupe} onClick={() => onDecider([suggestion.id], 'acceptee')}>{k('accepter')}</button>}
        {suggestion.peut && <button type="button" className="fl-redac-action" disabled={occupe} onClick={() => onDecider([suggestion.id], 'refusee')}>{k('refuser')}</button>}
        <button type="button" className="fl-redac-action" onClick={() => onVoir(suggestion)}>{k('voir')}</button>
      </span>
    </li>
  );
}

export default function PanneauSuggestions({
  actif, statut, items, decidables, onVoir, onDecider, onRecharger,
  total: totalServeur, suivante = null, tronque = false, onSuivantes, onToutCharger,
}) {
  const { t } = useTranslation();
  const k = (cle, o) => t(`casedetail.redaction.revue.${cle}`, o);
  const kr = (cle, o) => t(`casedetail.redaction.${cle}`, o);
  const [confirmation, setConfirmation] = useState(null);
  const [occupe, setOccupe] = useState(false);
  const [message, setMessage] = useState(null);

  const decider = async (ids, decision) => {
    setOccupe(true);
    setMessage(null);
    const r = await onDecider(ids, decision);
    setOccupe(false);
    setConfirmation(null);
    if (!r.ok) setMessage({ erreur: true, texte: k(`err_${r.code}`) });
    else if (r.ambigues > 0) setMessage({ erreur: false, texte: k('ambigues', { count: r.ambigues }) });
    else if (r.ignorees > 0) setMessage({ erreur: false, texte: k('ignorees', { count: r.ignorees }) });
  };

  const total = Number.isInteger(totalServeur) ? totalServeur : items.length;
  const parLots = total > TOUT_DECIDER_MAX;

  const suivantes = async () => {
    if (!onSuivantes) return;
    setOccupe(true);
    const r = await onSuivantes();
    setOccupe(false);
    setMessage(r && r.ok === false ? { erreur: true, texte: k('err_suivantes') } : null);
  };

  const demanderConfirmation = async (decision) => {
    setMessage(null);
    if (suivante !== null && onToutCharger) {
      setOccupe(true);
      const r = await onToutCharger();
      setOccupe(false);
      if (r && r.ok === false) {
        setMessage({ erreur: true, texte: k('err_suivantes') });
        return;
      }
    }
    setConfirmation(decision);
  };

  const voir = (suggestion) => {
    setMessage(onVoir(suggestion) ? null : { erreur: true, texte: k('introuvable_texte') });
  };

  if (!actif) return <p className="fl-revue-etat">{k('indisponible')}</p>;

  let corps;
  if (statut === 'erreur') {
    corps = (
      <p className="fl-revue-etat" role="alert">
        {k('erreur')}
        {' '}
        <button type="button" className="fl-redac-action" onClick={onRecharger}>{k('reessayer')}</button>
      </p>
    );
  } else if (statut !== 'ok') {
    corps = <p className="fl-revue-etat" role="status">{k('chargement')}</p>;
  } else if (tronque) {
    corps = <p className="fl-revue-etat" role="status">{k('tronque', { total })}</p>;
  } else if (items.length === 0) {
    corps = <p className="fl-revue-etat">{k('vide')}</p>;
  } else {
    corps = (
      <>
        <ul className="fl-revue-liste">
          {items.map((s) => <Ligne key={s.id} suggestion={s} occupe={occupe} k={k} kr={kr} onVoir={voir} onDecider={decider} />)}
        </ul>
        {items.length < total && <p className="fl-revue-etat" role="status">{k('charge_sur_total', { charges: items.length, total })}</p>}
        {suivante !== null && onSuivantes && (
          <button type="button" className="fl-redac-action" disabled={occupe} onClick={suivantes}>{k('afficher_suivantes')}</button>
        )}
      </>
    );
  }

  const nombre = statut === 'ok' ? total : null;
  return (
    <section className="fl-revue" aria-label={k('titre')}>
      <div className="fl-revue-entete">
        <h3 className="fl-revue-titre">{nombre === null ? k('titre') : k('titre_nombre', { count: nombre })}</h3>
        {statut === 'ok' && !tronque && !parLots && decidables.length > 0 && !confirmation && (
          <>
            <button type="button" className="fl-redac-action" disabled={occupe} onClick={() => demanderConfirmation('acceptee')}>{k('tout_accepter')}</button>
            <button type="button" className="fl-redac-action" disabled={occupe} onClick={() => demanderConfirmation('refusee')}>{k('tout_refuser')}</button>
          </>
        )}
      </div>
      {confirmation && (
        <div className="fl-revue-confirmation" role="group" aria-label={k(`confirmer_${confirmation}`, { count: decidables.length })}>
          <span>{k(`confirmer_${confirmation}`, { count: decidables.length })}</span>
          <button type="button" className="fl-redac-action" disabled={occupe} onClick={() => decider(null, confirmation)}>{k('confirmer')}</button>
          <button type="button" className="fl-redac-action" disabled={occupe} onClick={() => setConfirmation(null)}>{k('annuler')}</button>
        </div>
      )}
      {statut === 'ok' && (parLots || tronque) && <p className="fl-revue-info" role="status">{k('par_lots')}</p>}
      {message && <p className={message.erreur ? 'fl-revue-erreur' : 'fl-revue-info'} role={message.erreur ? 'alert' : 'status'}>{message.texte}</p>}
      {corps}
      <p className="fl-revue-note">{k('note')}</p>
    </section>
  );
}
