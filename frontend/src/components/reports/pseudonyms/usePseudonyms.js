import { useCallback, useEffect, useState } from 'react';
import { reportsAPI } from '../../../utils/api';

const LOADING = { status: 'loading', people: 0, labels: [] };
const REPLACED_BY_DEFAULT = ['executive', 'technical'];

export default function usePseudonyms(caseId, audience) {
  const [summary, setSummary] = useState(LOADING);
  const [attempt, setAttempt] = useState(0);
  const [choices, setChoices] = useState({});
  const key = audience ?? 'full';

  useEffect(() => { setChoices({}); }, [caseId]);

  useEffect(() => {
    let alive = true;
    setSummary(LOADING);
    Promise.resolve().then(() => reportsAPI.pseudonymSummary(caseId)).then(({ data }) => {
      if (!Number.isInteger(data?.people) || !Array.isArray(data.labels)) throw new Error('invalid_response');
      if (alive) setSummary({ status: 'ready', people: data.people, labels: data.labels });
    }).catch(() => { if (alive) setSummary({ status: 'error', people: 0, labels: [] }); });
    return () => { alive = false; };
  }, [caseId, attempt]);

  const reload = useCallback(() => setAttempt((n) => n + 1), []);
  const choose = useCallback((active) => setChoices((c) => ({ ...c, [key]: active })), [key]);
  // While the table is unknown the request is kept, so the server refuses rather than printing real names.
  const empty = summary.status === 'ready' && summary.people === 0;
  const active = !empty && (choices[key] ?? REPLACED_BY_DEFAULT.includes(audience));
  // An empty table may have been filled since: leaving the option out lets the server ask again.
  return { ...summary, active, requested: empty ? undefined : active, choose, reload };
}
