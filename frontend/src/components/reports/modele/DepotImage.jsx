import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useEditeur } from './contexte';
import { modelesAPI } from './modelesAPI';

const RAISONS = new Set(['logo_type_refuse', 'logo_trop_lourd', 'logo_illisible', 'logo_trop_grande', 'logos_quota']);

export default function DepotImage({ libelle, aide, onDepose, desactive = false }) {
  const { t } = useTranslation();
  const { templateId } = useEditeur();
  const id = useId();
  const [refus, setRefus] = useState(null);
  const [enCours, setEnCours] = useState(false);

  const deposer = async (fichier) => {
    if (!fichier) return;
    setRefus(null);
    setEnCours(true);
    try {
      const { data } = await modelesAPI.deposerLogo(templateId, fichier);
      onDepose(data, fichier);
    } catch (err) {
      const code = err?.response?.data?.code || 'erreur_serveur';
      const raison = RAISONS.has(code)
        ? t(`modeleEditeur.garde.raisons.${code}`)
        : t('modeleEditeur.garde.raisons.autre', { code });
      setRefus(t('modeleEditeur.garde.logo_refuse', { raison }));
    } finally {
      setEnCours(false);
    }
  };

  return (
    <div className="fl-mod-champ">
      <label htmlFor={id} className="fl-mod-action">{libelle}</label>
      <input
        id={id}
        type="file"
        className="fl-mod-fichier"
        accept="image/png,image/jpeg"
        disabled={desactive || enCours}
        onChange={(e) => { deposer(e.target.files?.[0]); e.target.value = ''; }}
      />
      {aide && <span className="fl-mod-aide">{aide}</span>}
      {refus && <span className="fl-mod-erreur" role="alert">{refus}</span>}
    </div>
  );
}
