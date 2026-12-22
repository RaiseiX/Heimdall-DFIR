import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { reportsAPI } from '../../../utils/api';
import { AUDIENCES } from '../collab/restriction.js';
import { audienceLabel } from '../exportTarget';
import useAudienceTemplates from '../useAudienceTemplates';
import '../exportTarget.css';

export default function AudienceTemplates({ caseId, templates }) {
  const { t } = useTranslation();
  const k = (key, o) => t(`casedetail.report_export.${key}`, o);
  const models = useAudienceTemplates(caseId);
  const [save, setSave] = useState({ status: 'idle', forbidden: false });

  const choose = async (audience, value) => {
    if (save.status === 'saving') return;
    setSave({ status: 'saving', forbidden: false });
    try {
      const { data } = await reportsAPI.setAudienceTemplates(caseId, { [audience]: value === '' ? null : Number(value) });
      models.setData(data);
      setSave({ status: 'saved', forbidden: false });
    } catch (e) {
      setSave({ status: 'error', forbidden: e?.response?.status === 403 });
    }
  };

  if (models.status === 'loading') return <span role="status">{k('model_loading')}</span>;
  if (models.status === 'error') {
    return (
      <span role="alert">
        {k('model_error')}{' '}
        <button type="button" className="fl-redac-action" onClick={models.retry}>{k('retry')}</button>
      </span>
    );
  }
  return (
    <fieldset className="fl-audience-templates">
      <legend>{k('models_legend')}</legend>
      {AUDIENCES.map((audience) => {
        const chosen = models.data.audiences[audience];
        const platform = models.data.defaults[audience];
        const known = !chosen || templates.some((m) => m.id === chosen.template_id);
        return (
          <label key={audience} data-audience-template={audience}>
            <span>{audienceLabel(t, audience)}</span>
            <select value={chosen ? String(chosen.template_id) : ''} onChange={(e) => choose(audience, e.target.value)}>
              <option value="">{platform ? k('platform_default', { name: platform.name }) : k('full_report_model')}</option>
              {!known && <option value={String(chosen.template_id)}>{k('model_archived', { name: chosen.name })}</option>}
              {templates.map((m) => <option key={m.id} value={String(m.id)}>{m.name}</option>)}
            </select>
          </label>
        );
      })}
      <p className="fl-export-target-note">{k('model_change_warning')}</p>
      {save.status === 'saving' && <span role="status">{k('model_saving')}</span>}
      {save.status === 'saved' && <span role="status">{k('model_saved')}</span>}
      {save.status === 'error' && <span className="fl-export-target-warning" role="alert">{k(save.forbidden ? 'model_forbidden' : 'model_save_error')}</span>}
    </fieldset>
  );
}
