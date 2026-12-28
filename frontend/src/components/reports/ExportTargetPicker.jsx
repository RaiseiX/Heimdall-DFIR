import { useId } from 'react';
import { useTranslation } from 'react-i18next';
import { AUDIENCES, TLP_LEVELS, TLP_LABELS } from './collab/restriction.js';
import { FORMATS, WORD, audienceLabel, isBelowReportTlp } from './exportTarget';
import useAudienceTemplates from './useAudienceTemplates';
import PseudonymOption from './pseudonyms/PseudonymOption';
import './exportTarget.css';

export default function ExportTargetPicker({ caseId, target, onChange, reportTlp = null, disabled = false, pseudonyms = null, format = null, onFormatChange = null }) {
  const { t } = useTranslation();
  const k = (key, o) => t(`casedetail.report_export.${key}`, o);
  const id = useId();
  const models = useAudienceTemplates(caseId, Boolean(target.audience), target.audience);
  const model = models.data?.audiences[target.audience] ?? models.data?.defaults[target.audience] ?? null;
  let modelName = k('model_same_as_full');
  if (model) modelName = model.archived ? k('model_archived', { name: model.name }) : model.name;

  return (
    <div className="fl-export-target">
      {onFormatChange && (
        <div className="fl-export-target-row">
          <span className="fl-export-target-label" id={`${id}-format`}>{k('format')}</span>
          <span className="fl-redac-segments" role="group" aria-labelledby={`${id}-format`}>
            {FORMATS.map((value) => (
              <button key={value} type="button" className="fl-redac-segment" aria-pressed={format === value} aria-describedby={value === WORD && format === WORD ? `${id}-word` : undefined} disabled={disabled} onClick={() => onFormatChange(value)}>
                {k(`format_${value}`)}
              </button>
            ))}
          </span>
        </div>
      )}
      {format === WORD && <p className="fl-export-target-note" id={`${id}-word`}>{k('word_note')}</p>}
      <div className="fl-export-target-row">
        <span className="fl-export-target-label" id={`${id}-audience`}>{k('audience')}</span>
        <span className="fl-redac-segments" role="group" aria-labelledby={`${id}-audience`}>
          {[null, ...AUDIENCES].map((audience) => (
            <button
              key={audience ?? 'full'}
              type="button"
              className="fl-redac-segment"
              aria-pressed={target.audience === audience}
              disabled={disabled}
              onClick={() => onChange({ ...target, audience })}
            >
              {audienceLabel(t, audience)}
            </button>
          ))}
        </span>
      </div>
      <div className="fl-export-target-row">
        <label className="fl-export-target-label" htmlFor={`${id}-tlp`}>{k('max_tlp')}</label>
        <select
          id={`${id}-tlp`}
          className="fl-export-target-select"
          value={target.tlp ?? ''}
          disabled={disabled}
          aria-describedby={reportTlp && reportTlp !== TLP_LEVELS[0] ? `${id}-floor` : undefined}
          onChange={(e) => onChange({ ...target, tlp: e.target.value || null })}
        >
          <option value="">{k('report_tlp')}</option>
          {TLP_LEVELS.map((level) => <option key={level} value={level} disabled={isBelowReportTlp(level, reportTlp)}>{TLP_LABELS[level]}</option>)}
        </select>
      </div>
      {reportTlp && reportTlp !== TLP_LEVELS[0] && <p className="fl-export-target-note" id={`${id}-floor`}>{k('tlp_floor', { level: TLP_LABELS[reportTlp] })}</p>}
      {isBelowReportTlp(target.tlp, reportTlp) && <p className="fl-export-target-warning" role="alert">{k('tlp_below_report')}</p>}
      {target.audience && (
        <div className="fl-export-target-row">
          <span className="fl-export-target-label">{k('model')}</span>
          {models.status === 'loading' && <span role="status">{k('model_loading')}</span>}
          {models.status === 'ready' && <span>{modelName}</span>}
          {models.status === 'error' && (
            <span role="alert">
              {k('model_error')}{' '}
              <button type="button" className="fl-redac-action" onClick={models.retry}>{k('retry')}</button>
            </span>
          )}
        </div>
      )}
      {pseudonyms && <PseudonymOption pseudonyms={pseudonyms} disabled={disabled} />}
    </div>
  );
}
