import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import useDialogue from './revue/useDialogue';
import { needsAnnexConfirmation, removesContent, targetLabel } from './exportTarget';
import { TLP_LABELS } from './collab/restriction.js';
import './exportTarget.css';

export default function ExportRemovalDialog({
  target, diffusion, status, report, error = null, changed = false, sectionLabel, onCancel, onRetry, onConfirm,
}) {
  const { t } = useTranslation();
  const k = (key, o) => t(`casedetail.report_export.${key}`, o);
  const id = useId();
  const { racine, circuler } = useDialogue(onCancel);
  // Bound to the digest, so that new data can never inherit an earlier confirmation.
  const [confirmedDigest, setConfirmedDigest] = useState(null);
  const ready = status === 'ready' && Boolean(report);
  const needsBox = ready && needsAnnexConfirmation(report);
  const confirmed = needsBox && confirmedDigest === report.annex.digest;
  const annexes = needsBox && (report.annex.total > 0 || report.annex.incomplete);
  const repeated = needsBox && report.repeated.total > 0;
  let confirmLabel = 'annex_confirm';
  if (repeated) confirmLabel = annexes ? 'confirm_all' : 'repeated_confirm';
  else if (annexes && report.annex.total === 0) confirmLabel = 'annex_confirm_incomplete';
  const tlp = !target.tlp && report?.tlp ? ` · ${TLP_LABELS[report.tlp]}` : '';

  return (
    <div className="fl-modal-overlay">
      <div ref={racine} className="fl-modal fl-export-removal" role="dialog" aria-modal="true" aria-labelledby={`${id}-title`} data-export-removal onKeyDown={circuler}>
        <h2 className="fl-modal-header fl-export-removal-title" id={`${id}-title`}>{k('removed_title')}</h2>
        <div className="fl-modal-body">
          <p className="fl-export-target-note">{`${targetLabel(t, target)}${tlp} · ${diffusion === 'interim' ? t('casedetail.report_interim.name') : t(`casedetail.report_diffusion.${diffusion}`)}`}</p>
          {changed && <p className="fl-export-target-warning" role="status">{k('changed')}</p>}
          {status === 'loading' && <p role="status">{k('loading')}</p>}
          {status === 'error' && (
            <p className="fl-export-target-warning" role="alert">
              {k(error === 'tlp_below_report' ? 'tlp_below_report' : error === 'timeout' ? 'load_timeout' : 'load_error')}{' '}
              <button type="button" className="fl-redac-action" onClick={onRetry}>{k('retry')}</button>
            </p>
          )}
          {ready && !removesContent(report) && <p>{k('nothing_removed')}</p>}
          {ready && (report.removedSections.length > 0 || report.passages.length > 0) && (
            <ul className="fl-export-removal-list">
              {report.removedSections.map((section) => <li key={`s:${section}`}>{k('removed_section', { section: sectionLabel(section) })}</li>)}
              {report.passages.map((p) => <li key={`p:${p.section}`}>{k('removed_passages', { count: p.count, section: sectionLabel(p.section) })}</li>)}
            </ul>
          )}
          {repeated && <p className="fl-export-target-warning">{k('repeated_text', { sections: report.repeated.sections.map(sectionLabel).join(', ') })}</p>}
          {annexes && (
            <section className="fl-export-removal-annex" aria-labelledby={`${id}-annex`}>
              <h3 id={`${id}-annex`}>{k('annex_title')}</h3>
              {report.annex.total > 0 && <p className="fl-export-target-note">{k('annex_explanation')}</p>}
              <ul className="fl-export-removal-list fl-export-removal-items">
                {report.annex.items.map((item) => (
                  <li key={`${item.type}:${item.id}`}>
                    <span className="fl-export-removal-type">{k(`item_${item.type}`)}</span>
                    <span className="fl-export-removal-value">{item.label}</span>
                  </li>
                ))}
              </ul>
              {report.annex.total > report.annex.items.length && <p className="fl-export-target-note">{k('annex_shown', { shown: report.annex.items.length, total: report.annex.total })}</p>}
              {report.annex.incomplete && <p className="fl-export-target-warning">{k('annex_incomplete')}</p>}
            </section>
          )}
          {needsBox && (
            <label className="fl-export-removal-confirm">
              <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmedDigest(e.target.checked ? report.annex.digest : null)} />
              <span>{k(confirmLabel)}</span>
            </label>
          )}
        </div>
        <div className="fl-modal-footer fl-export-removal-actions">
          <button type="button" className="fl-redac-action" onClick={onCancel}>{k('cancel')}</button>
          <button
            type="button"
            className="fl-redac-action fl-redac-action-primaire"
            data-export-confirm
            disabled={!ready || (needsBox && !confirmed)}
            onClick={() => onConfirm(needsBox ? report.annex.digest : null)}
          >
            {k('export')}
          </button>
        </div>
      </div>
    </div>
  );
}
