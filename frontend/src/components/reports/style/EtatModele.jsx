import { useTranslation } from 'react-i18next';

export default function EtatModele({ statut, modele, onRecharger }) {
  const { t } = useTranslation();
  const k = (cle, o) => t(`casedetail.redaction.editeur.${cle}`, o);
  if (statut === 'erreur') {
    return (
      <div className="fl-redac-modele fl-redac-modele-alerte" role="status">
        <span>{k('modele_erreur')}</span>
        <button type="button" className="fl-redac-action" onClick={onRecharger}>{k('reessayer')}</button>
      </div>
    );
  }
  if (!modele) return null;
  return (
    <div className="fl-redac-modele" role="status">
      <span data-modele={modele.id}>{k('modele_nom', { nom: modele.nom, numero: modele.numero })}</span>
      {statut === 'polices_indisponibles' && <span className="fl-redac-modele-avertissement">{k('modele_polices_indisponibles')}</span>}
    </div>
  );
}
