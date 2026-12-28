import { useEffect, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { ChevronDown, ChevronRight } from 'lucide-react';
import { reportsAPI } from '../../utils/api';
import { TLP_LABELS } from './collab/restriction.js';
import useRevue from './editor/useRevue';
import { WORD, audienceLabel, formatOf, saveBlob, serverFilename } from './exportTarget';
import './exportTarget.css';

const DISTRIBUTIONS = ['brouillon', 'finale'];
const APPROVED = ['approuve', 'livre'];
const PACKAGE_ERRORS = ['signing_unavailable', 'package_not_approved', 'pseudonyms_changed', 'pdf_altere', 'pdf_missing', 'package_altered', 'rate_limited'];

// A refused download answers with a blob, so its code has to be read back from it.
async function errorCode(error) {
  const data = error?.response?.data;
  let code = data?.code;
  if (data instanceof Blob) {
    try { code = JSON.parse(await data.text()).code; } catch { code = null; }
  }
  return PACKAGE_ERRORS.includes(code) ? code : 'failed';
}

export default function ExportedReports({ caseId, refreshKey = null }) {
  const { t, i18n } = useTranslation();
  const k = (key, o) => t(`casedetail.report_export.${key}`, o);
  const p = (key, o) => t(`casedetail.report_package.${key}`, o);
  const id = useId();
  const review = useRevue({ caseId });
  const [open, setOpen] = useState(false);
  const [state, setState] = useState({ status: 'loading', reports: [] });
  const [packages, setPackages] = useState({ status: 'loading' });
  const [attempt, setAttempt] = useState(0);
  const [failed, setFailed] = useState(null);
  const [busy, setBusy] = useState(null);
  const [message, setMessage] = useState('');

  useEffect(() => {
    if (!open) return undefined;
    let alive = true;
    setState({ status: 'loading', reports: [] });
    setPackages({ status: 'loading' });
    Promise.resolve().then(() => reportsAPI.list(caseId)).then(({ data }) => {
      if (!Array.isArray(data)) throw new Error('invalid_response');
      if (alive) setState({ status: 'ready', reports: data });
    }).catch(() => { if (alive) setState({ status: 'error', reports: [] }); });
    Promise.resolve().then(() => reportsAPI.packages(caseId)).then(({ data }) => {
      if (!Array.isArray(data?.packages)) throw new Error('invalid_response');
      if (alive) setPackages({ status: 'ready', signing: data.signing_configured === true, ids: new Set(data.packages.map((x) => x.report_id)) });
    }).catch(() => { if (alive) setPackages({ status: 'error' }); });
    return () => { alive = false; };
  }, [open, caseId, refreshKey, attempt]);

  const download = async (report) => {
    setFailed(null);
    try {
      const { data, headers } = await reportsAPI.download(report.id);
      saveBlob(data, serverFilename(headers) || `${report.title}.${formatOf(report)}`);
    } catch {
      setFailed({ id: report.id, text: t('casedetail.report_download_failed') });
    }
  };

  const onPackage = async (report, step, work, done) => {
    setFailed(null);
    setBusy(report.id);
    setMessage(p(step));
    try {
      await work();
      setMessage(done);
    } catch (error) {
      setMessage('');
      setFailed({ id: report.id, text: p(`error_${await errorCode(error)}`) });
    } finally {
      setBusy(null);
    }
  };
  const prepare = (report) => onPackage(report, 'preparing', async () => {
    await reportsAPI.createPackage(caseId, report.id);
    setPackages((x) => (x.status === 'ready' ? { ...x, ids: new Set([...x.ids, report.id]) } : x));
    review.recharger();
  }, p('ready'));
  const downloadPackage = (report) => onPackage(report, 'downloading', async () => {
    const { data, headers } = await reportsAPI.downloadPackage(caseId, report.id);
    saveBlob(data, serverFilename(headers) || 'report-package.zip', 'application/zip');
  }, '');

  const date = (iso) => new Date(iso).toLocaleString(i18n.language);
  const approved = APPROVED.includes(review.statut);
  const waiting = packages.status === 'ready' && state.reports.some((r) => formatOf(r) !== WORD && r.diffusion === 'finale' && !packages.ids.has(r.id));
  let note = null;
  let retry = null;
  if (packages.status === 'loading') note = p('loading');
  else if (packages.status === 'error') { note = p('unavailable'); retry = () => setAttempt((n) => n + 1); }
  else if (waiting && !packages.signing) note = p('error_signing_unavailable');
  else if (waiting && !review.statut && review.erreur) { note = p('review_unavailable'); retry = review.recharger; }
  else if (waiting && review.statut && !approved) note = p('needs_approval');

  const packageCell = (report) => {
    if (formatOf(report) === WORD || report.diffusion !== 'finale' || packages.status !== 'ready') return null;
    const names = { date: date(report.created_at), audience: audienceLabel(t, report.audience) };
    const done = packages.ids.has(report.id);
    const working = busy === report.id;
    const unavailable = !done && (!packages.signing || !approved);
    const blocked = busy !== null || unavailable;
    const idle = done ? 'download' : 'prepare';
    // aria-disabled keeps the focus on the button while its action runs.
    return (
      <button type="button" className="fl-redac-action" aria-disabled={blocked} aria-describedby={unavailable && note ? `${id}-note` : undefined} aria-label={working ? undefined : p(`${idle}_of`, names)} onClick={() => { if (!blocked) (done ? downloadPackage : prepare)(report); }}>
        {p(working ? (done ? 'downloading' : 'preparing') : idle)}
      </button>
    );
  };

  return (
    <div className="fl-export-history">
      <button type="button" className="fl-redac-action fl-export-history-toggle" aria-expanded={open} aria-controls={`${id}-list`} onClick={() => setOpen((v) => !v)}>{open ? <ChevronDown size={14} aria-hidden="true" /> : <ChevronRight size={14} aria-hidden="true" />}{k('exported_title')}</button>
      <div id={`${id}-list`} hidden={!open}>
        <span className="fl-export-history-status" role="status">{message}</span>
        {open && state.status === 'loading' && <p role="status">{k('exported_loading')}</p>}
        {open && state.status === 'error' && (
          <p className="fl-export-target-warning" role="alert">
            {k('exported_error')}{' '}
            <button type="button" className="fl-redac-action" onClick={() => setAttempt((n) => n + 1)}>{k('retry')}</button>
          </p>
        )}
        {open && state.status === 'ready' && state.reports.length === 0 && <p className="fl-export-target-note">{k('exported_empty')}</p>}
        {open && state.status === 'ready' && state.reports.length > 0 && (
          <>
            <ul className="fl-export-history-list">
              {state.reports.map((report) => (
                <li key={report.id}>
                  <span>{date(report.created_at)}</span>
                  <span>{k(`format_${formatOf(report)}`)}</span>
                  <span>{audienceLabel(t, report.audience)}</span>
                  {formatOf(report) === WORD && <span>{k('working_copy')}</span>}
                  {formatOf(report) !== WORD && DISTRIBUTIONS.includes(report.diffusion) && <span>{report.interim_number ? t('casedetail.report_interim.step', { number: report.interim_number }) : t(`casedetail.report_diffusion.${report.diffusion}`)}</span>}
                  <span className="fl-export-history-tlp">{TLP_LABELS[report.tlp] || k('no_tlp')}</span>
                  {report.pseudonymized && <span>{t('casedetail.report_pseudonyms.exported')}</span>}
                  <button type="button" className="fl-redac-action" aria-label={k('download_of', { format: k(`format_${formatOf(report)}`), date: date(report.created_at), audience: audienceLabel(t, report.audience) })} onClick={() => download(report)}>{k('download')}</button>
                  <span className="fl-export-history-package">{packageCell(report)}</span>
                  {failed?.id === report.id && <span className="fl-export-target-warning fl-export-history-error" role="alert">{failed.text}</span>}
                </li>
              ))}
            </ul>
            {note && (
              <p id={`${id}-note`} className={retry ? 'fl-export-target-warning fl-export-history-note' : 'fl-export-target-note fl-export-history-note'} role={retry ? 'alert' : undefined}>
                {note}{retry && <>{' '}<button type="button" className="fl-redac-action" onClick={retry}>{k('retry')}</button></>}
              </p>
            )}
          </>
        )}
      </div>
    </div>
  );
}
