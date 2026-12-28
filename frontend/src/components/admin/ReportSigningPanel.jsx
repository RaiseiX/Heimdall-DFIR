import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { adminAPI } from '../../utils/api';
import { saveBlob } from '../reports/exportTarget';
import './reportSigning.css';

const day = (iso) => (typeof iso === 'string' ? iso.slice(0, 10) : '');
const grouped = (fingerprint) => (String(fingerprint).match(/.{1,4}/g) ?? []).join(' ');

function Key({ entry, t }) {
  const [copied, setCopied] = useState(null);
  const short = entry.fingerprint.slice(0, 8);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(grouped(entry.fingerprint));
      setCopied(true);
    } catch {
      setCopied(false);
    }
  };
  return (
    <div className="fl-signing-key">
      <dl>
        <dt>{t('admin.report_signing.fingerprint')}</dt>
        <dd className="fl-signing-mono">{grouped(entry.fingerprint)}</dd>
        <dt>{t('admin.report_signing.first_used')}</dt>
        <dd>{day(entry.first_used_at) || t('admin.report_signing.never_used')}</dd>
      </dl>
      <button type="button" className="fl-redac-action" aria-label={`${t('admin.report_signing.copy')} ${short}`} onClick={copy}>{t('admin.report_signing.copy')}</button>
      <button type="button" className="fl-redac-action" aria-label={`${t('admin.report_signing.download')} ${short}`} onClick={() => saveBlob(entry.public_key_pem, `heimdall-public-key-${short}.pem`, 'application/x-pem-file')}>{t('admin.report_signing.download')}</button>
      <span role="status">{copied === null ? '' : t(copied ? 'admin.report_signing.copied' : 'admin.report_signing.copy_failed')}</span>
    </div>
  );
}

export default function ReportSigningPanel() {
  const { t } = useTranslation();
  const [state, setState] = useState({ status: 'loading' });
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    let alive = true;
    setState({ status: 'loading' });
    adminAPI.reportSigning().then(({ data }) => {
      if (!Array.isArray(data?.previous)) throw new Error('invalid_response');
      if (alive) setState(data);
    }).catch(() => { if (alive) setState({ status: 'error' }); });
    return () => { alive = false; };
  }, [attempt]);

  return (
    <section className="fl-signing" aria-labelledby="report-signing-title">
      <h2 id="report-signing-title">{t('admin.report_signing.title')}</h2>
      {state.status === 'loading' && <p role="status">{t('admin.report_signing.loading')}</p>}
      {state.status === 'error' && <p role="alert">{t('admin.report_signing.error')} <button type="button" className="fl-redac-action" onClick={() => setAttempt((n) => n + 1)}>{t('casedetail.report_export.retry')}</button></p>}
      {(state.status === 'missing' || state.status === 'invalid') && <p className="fl-signing-warning">{t(`admin.report_signing.${state.status}`)}</p>}
      {state.current && <Key entry={state.current} t={t} />}
      {state.current && <p className="fl-signing-note">{t('admin.report_signing.share_hint')}</p>}
      {state.previous && (
        <>
          <h3>{t('admin.report_signing.previous')}</h3>
          {state.previous.length === 0 ? <p className="fl-signing-note">{t('admin.report_signing.previous_empty')}</p>
            : state.previous.map((entry) => <Key key={entry.fingerprint} entry={entry} t={t} />)}
          <p className="fl-signing-note">{t('admin.report_signing.private_key')}</p>
        </>
      )}
    </section>
  );
}
