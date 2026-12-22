import { useEffect, useState } from 'react';
import { reportsAPI } from '../../utils/api';

export default function useAudienceTemplates(caseId, enabled = true, reloadKey = null) {
  const [state, setState] = useState({ status: 'loading', data: null });
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    if (!enabled) return undefined;
    let alive = true;
    setState({ status: 'loading', data: null });
    Promise.resolve().then(() => reportsAPI.audienceTemplates(caseId)).then(({ data }) => {
      if (!data?.audiences || !data?.defaults) throw new Error('invalid_response');
      if (alive) setState({ status: 'ready', data });
    }).catch(() => { if (alive) setState({ status: 'error', data: null }); });
    return () => { alive = false; };
  }, [caseId, enabled, attempt, reloadKey]);
  return {
    ...state,
    retry: () => setAttempt((n) => n + 1),
    setData: (data) => setState({ status: 'ready', data }),
  };
}
