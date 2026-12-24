import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { reportsAPI } from '../../utils/api';
import { useSectionLabel } from './sections/sectionTitles';
import { isTargeted, loadRemovalReport, needsAnnexConfirmation, targetKey } from './exportTarget';
import './exportTarget.css';

export default function PreviewAnnexNotice({ caseId, target }) {
  const { t } = useTranslation();
  const k = (key, o) => t(`casedetail.report_export.${key}`, o);
  const sectionLabel = useSectionLabel();
  const key = `${caseId}:${targetKey(target)}`;
  const [result, setResult] = useState({ key: null });
  const [attempt, setAttempt] = useState(0);
  const targeted = isTargeted(target);

  useEffect(() => {
    if (!targeted) return undefined;
    let alive = true;
    setResult({ key: null });
    loadRemovalReport(reportsAPI, caseId, target).then((loaded) => { if (alive) setResult({ key, ...loaded }); });
    return () => { alive = false; };
  }, [key, targeted, attempt]);

  if (!targeted) return null;
  if (result.key !== key) return <p className="fl-export-target-note" role="status">{k('loading')}</p>;
  if (result.error) {
    return (
      <p className="fl-export-target-warning" role="alert">
        {k(result.error === 'tlp_below_report' ? 'tlp_below_report' : 'load_error')}{' '}
        <button type="button" className="fl-redac-action" onClick={() => setAttempt((n) => n + 1)}>{k('retry')}</button>
      </p>
    );
  }
  if (!needsAnnexConfirmation(result.report)) return null;
  const { annex, repeated } = result.report;
  const titles = repeated.sections.map((section) => sectionLabel(section)).join(', ');
  return (
    <div role="status">
      {annex.total > 0 && <p className="fl-export-target-warning">{k('preview_annex', { count: annex.total })}</p>}
      {annex.incomplete && <p className="fl-export-target-warning">{k('annex_incomplete')}</p>}
      {repeated.total > 0 && <p className="fl-export-target-warning">{k('repeated_text', { sections: titles })}</p>}
    </div>
  );
}
