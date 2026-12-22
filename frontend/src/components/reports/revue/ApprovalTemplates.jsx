import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { reportsAPI } from '../../../utils/api';
import { AUDIENCES } from '../collab/restriction.js';
import { audienceLabel } from '../exportTarget';
import '../exportTarget.css';

export default function ApprovalTemplates({ caseId, onReady }) {
  const { t } = useTranslation();
  const k = (key, o) => t(`casedetail.report_export.${key}`, o);
  const [state, setState] = useState({ status: 'loading' });
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let alive = true;
    setState({ status: 'loading' });
    onReady(false);
    Promise.all([
      Promise.resolve().then(() => reportsAPI.audienceTemplates(caseId)),
      Promise.resolve().then(() => reportsAPI.modeleResolu(caseId)),
    ]).then(([choices, full]) => {
      if (!choices.data?.audiences || !choices.data?.defaults) throw new Error('invalid_response');
      if (!alive) return;
      setState({ status: 'ready', choices: choices.data, full: full.data });
      onReady(true);
    }).catch(() => { if (alive) setState({ status: 'error' }); });
    return () => { alive = false; };
  }, [caseId, attempt, onReady]);

  const name = (audience) => {
    const model = state.choices.audiences[audience] ?? state.choices.defaults[audience];
    if (!model) return k('model_same_as_full');
    return model.archived ? k('model_archived', { name: model.name }) : model.name;
  };

  return (
    <>
      <p>{k('approval_scope')}</p>
      {state.status === 'loading' && <p role="status">{k('model_loading')}</p>}
      {state.status === 'error' && (
        <p className="fl-export-target-warning">
          {k('model_error')}{' '}
          <button type="button" className="fl-redac-action" onClick={() => setAttempt((n) => n + 1)}>{k('retry')}</button>
        </p>
      )}
      {state.status === 'ready' && (
        <ul className="fl-approval-templates">
          <li data-approval-audience="full">
            <span>{audienceLabel(t, null)}</span>
            <span>{state.full?.nom ? k('model_revision', { name: state.full.nom, number: state.full.numero }) : k('standard_model')}</span>
          </li>
          {AUDIENCES.map((audience) => (
            <li key={audience} data-approval-audience={audience}>
              <span>{audienceLabel(t, audience)}</span>
              <span>{name(audience)}</span>
            </li>
          ))}
        </ul>
      )}
    </>
  );
}
