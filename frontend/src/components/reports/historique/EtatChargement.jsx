import { useTranslation } from 'react-i18next';

export default function EtatChargement({ etat, erreur }) {
  const { t } = useTranslation();
  const h = (cle) => t(`casedetail.redaction.historique.${cle}`);
  if (etat.statut === 'chargement') return <p className="fl-hist-etat" role="status">{h('chargement')}</p>;
  return (
    <p className="fl-hist-erreur" role="alert">
      {erreur}
      {' '}
      <button type="button" className="fl-redac-action" onClick={etat.recharger}>{h('reessayer')}</button>
    </p>
  );
}

export function erreurVue(h, etat) {
  if (etat.cle) return h(etat.cle);
  if (etat.code === 429) return h('comparaison_en_cours');
  return h('erreur_vue');
}
