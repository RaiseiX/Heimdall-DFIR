import { useId } from 'react';
import { useTranslation } from 'react-i18next';
import './pseudonyms.css';

export default function PseudonymOption({ pseudonyms, disabled = false }) {
  const { t } = useTranslation();
  const k = (key, o) => t(`casedetail.report_pseudonyms.${key}`, o);
  const id = useId();
  const { status, people, labels, active, choose, reload, openTable } = pseudonyms;

  return (
    <div className="fl-export-target-row">
      <span className="fl-export-target-label" id={`${id}-label`}>{k('names')}</span>
      {status === 'loading' && <span role="status">{k('loading')}</span>}
      {status === 'error' && (
        <span role="alert">
          {k('summary_error')}{' '}
          <button type="button" className="fl-redac-action" onClick={reload}>{k('retry')}</button>
        </span>
      )}
      {status === 'ready' && people === 0 && <span className="fl-export-target-note">{k('empty')}</span>}
      {(status === 'error' || people > 0) && (
        <label className="fl-export-removal-confirm">
          <input type="checkbox" checked={active} disabled={disabled} aria-describedby={`${id}-label`} onChange={(e) => choose(e.target.checked)} />
          <span>{k(status === 'error' ? 'replace_unknown' : people === 1 ? 'replace_single' : 'replace_range', { people, first: labels[0], last: labels[labels.length - 1] })}</span>
        </label>
      )}
      {active && status === 'ready' && <span className="fl-export-target-note">{k('listed_only')}</span>}
      {openTable && <button type="button" className="fl-redac-action" disabled={disabled} onClick={openTable}>{k('open_table')}</button>}
    </div>
  );
}
