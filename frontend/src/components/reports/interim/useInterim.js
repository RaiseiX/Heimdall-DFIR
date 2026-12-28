import { useCallback, useEffect, useState } from 'react';
import { reportsAPI } from '../../../utils/api';

const LOADING = { status: 'loading', number: null, section: null, line: null, last: null };

export default function useInterim(caseId, revision = null) {
  const [state, setState] = useState(LOADING);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    if (!caseId) return undefined;
    let alive = true;
    Promise.resolve().then(() => reportsAPI.interim(caseId)).then(({ data }) => {
      if (!Number.isInteger(data?.number) || typeof data.section !== 'string') throw new Error('invalid_response');
      if (alive) setState({ status: 'ready', number: data.number, section: data.section, line: typeof data.line === 'string' ? data.line : null, last: data.last || null });
    }).catch(() => { if (alive) setState({ ...LOADING, status: 'error' }); });
    return () => { alive = false; };
  }, [caseId, revision, attempt]);
  const reload = useCallback(() => setAttempt((n) => n + 1), []);
  return { ...state, reload };
}
