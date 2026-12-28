import { useEffect, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { ChevronDown, ChevronRight } from 'lucide-react';
import { reportsAPI } from '../../utils/api';
import { TLP_LABELS } from './collab/restriction.js';
import { audienceLabel, saveBlob, serverFilename } from './exportTarget';
import './exportTarget.css';

const DISTRIBUTIONS = ['brouillon', 'finale'];

export default function ExportedReports({ caseId, refreshKey = null }) {
  const { t, i18n } = useTranslation();
  const k = (key, o) => t(`casedetail.report_export.${key}`, o);
  const id = useId();
  const [open, setOpen] = useState(false);
  const [state, setState] = useState({ status: 'loading', reports: [] });
  const [attempt, setAttempt] = useState(0);
  const [failed, setFailed] = useState(null);

  useEffect(() => {
    if (!open) return undefined;
    let alive = true;
    setState({ status: 'loading', reports: [] });
    Promise.resolve().then(() => reportsAPI.list(caseId)).then(({ data }) => {
      if (!Array.isArray(data)) throw new Error('invalid_response');
      if (alive) setState({ status: 'ready', reports: data });
    }).catch(() => { if (alive) setState({ status: 'error', reports: [] }); });
    return () => { alive = false; };
  }, [open, caseId, refreshKey, attempt]);

  const download = async (report) => {
    setFailed(null);
    try {
      const { data, headers } = await reportsAPI.download(report.id);
      saveBlob(data, serverFilename(headers) || `${report.title}.pdf`);
    } catch {
      setFailed(report.id);
    }
  };

  const date = (iso) => new Date(iso).toLocaleString(i18n.language);

  return (
    <div className="fl-export-history">
      <button type="button" className="fl-redac-action fl-export-history-toggle" aria-expanded={open} aria-controls={`${id}-list`} onClick={() => setOpen((v) => !v)}>{open ? <ChevronDown size={14} aria-hidden="true" /> : <ChevronRight size={14} aria-hidden="true" />}{k('exported_title')}</button>
      <div id={`${id}-list`} hidden={!open}>
        {open && state.status === 'loading' && <p role="status">{k('exported_loading')}</p>}
        {open && state.status === 'error' && (
          <p className="fl-export-target-warning" role="alert">
            {k('exported_error')}{' '}
            <button type="button" className="fl-redac-action" onClick={() => setAttempt((n) => n + 1)}>{k('retry')}</button>
          </p>
        )}
        {open && state.status === 'ready' && state.reports.length === 0 && <p className="fl-export-target-note">{k('exported_empty')}</p>}
        {open && state.status === 'ready' && state.reports.length > 0 && (
          <ul className="fl-export-history-list">
            {state.reports.map((report) => (
              <li key={report.id}>
                <span>{date(report.created_at)}</span>
                <span>{audienceLabel(t, report.audience)}</span>
                {DISTRIBUTIONS.includes(report.diffusion) && <span>{report.interim_number ? t('casedetail.report_interim.step', { number: report.interim_number }) : t(`casedetail.report_diffusion.${report.diffusion}`)}</span>}
                <span className="fl-export-history-tlp">{TLP_LABELS[report.tlp] || k('no_tlp')}</span>
                {report.pseudonymized && <span>{t('casedetail.report_pseudonyms.exported')}</span>}
                <button type="button" className="fl-redac-action" aria-label={k('download_of', { date: date(report.created_at), audience: audienceLabel(t, report.audience) })} onClick={() => download(report)}>{k('download')}</button>
                {failed === report.id && <span className="fl-export-target-warning" role="alert">{t('casedetail.report_download_failed')}</span>}
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
