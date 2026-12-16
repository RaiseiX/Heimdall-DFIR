import { useTranslation } from 'react-i18next';

const CHOIX = ['brouillon', 'finale'];

export default function DiffusionRapport({ valeur, onChange, desactive = false }) {
  const { t } = useTranslation();
  return (
    <span className="fl-redac-segments" role="group" aria-label={t('casedetail.report_diffusion.libelle')}>
      {CHOIX.map((c) => (
        <button key={c} type="button" className="fl-redac-segment" aria-pressed={valeur === c} disabled={desactive} onClick={() => onChange(c)}>
          {t(`casedetail.report_diffusion.${c}`)}
        </button>
      ))}
    </span>
  );
}
