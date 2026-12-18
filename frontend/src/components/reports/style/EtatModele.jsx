import { useTranslation } from 'react-i18next';
import ChoixModele from './ChoixModele';

export default function EtatModele({ statut, modele, onRecharger, caseId = null, onChange = null, peutChoisir = true }) {
  const { t } = useTranslation();
  const k = (cle, o) => t(`casedetail.redaction.editeur.${cle}`, o);
  const choix = peutChoisir && caseId && onChange && statut !== 'chargement' && statut !== 'erreur'
    ? <ChoixModele caseId={caseId} modeleId={modele ? modele.id : null} onChange={onChange} />
    : null;
  if (statut === 'erreur') {
    return (
      <div className="fl-redac-modele fl-redac-modele-alerte" role="status">
        <span>{k('modele_erreur')}</span>
        <button type="button" className="fl-redac-action" onClick={onRecharger}>{k('reessayer')}</button>
      </div>
    );
  }
  if (!modele && !choix) return null;
  return (
    <div className="fl-redac-modele" role="status">
      {modele && <span data-modele={modele.id}>{k('modele_nom', { nom: modele.nom, numero: modele.numero })}</span>}
      {modele && statut === 'polices_indisponibles' && <span className="fl-redac-modele-avertissement">{k('modele_polices_indisponibles')}</span>}
      {choix}
    </div>
  );
}
