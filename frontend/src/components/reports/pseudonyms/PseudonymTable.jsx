import { useEffect, useId, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { reportsAPI } from '../../../utils/api';
import useDialogue from '../revue/useDialogue';
import '../exportTarget.css';
import './pseudonyms.css';

const TERM_MAX = 200;
const ERRORS = ['pseudonym_invalid', 'pseudonym_term_taken', 'pseudonym_limit', 'pseudonym_not_found', 'rate_limited'];
const NO_SUGGESTIONS = { accounts: [], more: 0, partial: false, status: 'loading' };

export function kindOf(term) {
  if (/^S-1-\d/i.test(term)) return 'sid';
  if (term.includes('@')) return 'email';
  return /\s/.test(term) ? 'name' : 'account';
}

function TermForm({ label, action, busy, onAdd, inputRef }) {
  const id = useId();
  const [term, setTerm] = useState('');
  const submit = async (e) => {
    e.preventDefault();
    if (term.trim() && await onAdd(term.trim())) setTerm('');
  };
  return (
    <form className="fl-pseudonym-form" onSubmit={submit}>
      <label className="sr-only" htmlFor={id}>{label}</label>
      <input ref={inputRef} id={id} type="text" className="fl-export-target-select" value={term} maxLength={TERM_MAX} placeholder={label} autoComplete="off" onChange={(e) => setTerm(e.target.value)} />
      <button type="submit" className="fl-redac-action" disabled={busy || !term.trim()}>{action}</button>
    </form>
  );
}

function Suggestion({ account, people, busy, k, onAdd, onDismiss }) {
  const [target, setTarget] = useState('');
  const person = people.find((p) => p.id === target);
  return (
    <li>
      <span className="fl-pseudonym-term">{account}</span>
      {people.length > 0 && (
        <select className="fl-export-target-select" value={person ? target : ''} disabled={busy} aria-label={k('target_of', { account })} onChange={(e) => setTarget(e.target.value)}>
          <option value="">{k('new_person')}</option>
          {people.map((p) => <option key={p.id} value={p.id}>{p.label}</option>)}
        </select>
      )}
      <button type="button" className="fl-redac-action" disabled={busy} aria-label={person ? k('add_account_to', { account, label: person.label }) : k('add_account', { account })} onClick={() => onAdd(person)}>{k('add')}</button>
      <button type="button" className="fl-redac-action" disabled={busy} aria-label={k('dismiss_account', { account })} onClick={onDismiss}>{k('dismiss')}</button>
    </li>
  );
}

export default function PseudonymTable({ caseId, onClose, onChange }) {
  const { t } = useTranslation();
  const k = (key, o) => t(`casedetail.report_pseudonyms.${key}`, o);
  const id = useId();
  const { racine, circuler } = useDialogue(onClose);
  const [table, setTable] = useState({ status: 'loading', people: [] });
  const [suggestions, setSuggestions] = useState(NO_SUGGESTIONS);
  const [attempt, setAttempt] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const personField = useRef(null);
  const acted = useRef(false);

  useEffect(() => {
    let alive = true;
    reportsAPI.pseudonyms(caseId).then(({ data }) => {
      if (!Array.isArray(data?.people)) throw new Error('invalid_response');
      if (alive) setTable({ status: 'ready', people: data.people });
    }).catch(() => { if (alive) setTable({ status: 'error', people: [] }); });
    reportsAPI.pseudonymSuggestions(caseId).then(({ data }) => {
      if (!Array.isArray(data?.accounts)) throw new Error('invalid_response');
      if (alive) setSuggestions({ ...data, status: 'ready' });
    }).catch(() => { if (alive) setSuggestions({ ...NO_SUGGESTIONS, status: 'error' }); });
    return () => { alive = false; };
  }, [caseId, attempt]);

  // The button that was used is disabled, then often removed, which would send the focus behind the window.
  useEffect(() => {
    if (acted.current && !busy && !racine.current?.contains(document.activeElement)) personField.current?.focus();
  }, [busy, table, suggestions]);

  const run = async (request) => {
    acted.current = true;
    setBusy(true);
    setError(null);
    try {
      await request();
      setAttempt((n) => n + 1);
      onChange();
      return true;
    } catch (e) {
      const code = e?.response?.data?.code;
      setError(ERRORS.includes(code) ? code : 'save_error');
      return false;
    } finally {
      setBusy(false);
    }
  };
  const addPerson = (term, kind) => run(() => reportsAPI.addPseudonym(caseId, [{ kind, term }]));
  const addTerm = (person, term) => run(() => reportsAPI.addPseudonymTerm(caseId, person.id, { kind: kindOf(term), term }));
  const readAccountsAgain = () => {
    setSuggestions(NO_SUGGESTIONS);
    setAttempt((n) => n + 1);
  };

  return (
    <div className="fl-modal-overlay">
      <div ref={racine} className="fl-modal fl-pseudonyms" role="dialog" aria-modal="true" aria-labelledby={`${id}-title`} data-pseudonym-table onKeyDown={circuler}>
        <h2 className="fl-modal-header fl-export-removal-title" id={`${id}-title`}>{k('table_title')}</h2>
        <div className="fl-modal-body">
          {table.status === 'loading' && <p role="status">{k('loading')}</p>}
          {table.status === 'error' && (
            <p className="fl-export-target-warning" role="alert">
              {k('table_error')}{' '}
              <button type="button" className="fl-redac-action" onClick={() => setAttempt((n) => n + 1)}>{k('retry')}</button>
            </p>
          )}
          {table.status === 'ready' && table.people.length === 0 && <p className="fl-export-target-note">{k('empty')}</p>}
          {table.status === 'ready' && table.people.length > 0 && (
            <table className="fl-pseudonym-table">
              <thead><tr><th scope="col">{k('pseudonym')}</th><th scope="col">{k('recognized')}</th></tr></thead>
              <tbody>
                {table.people.map((person) => (
                  <tr key={person.id}>
                    <th scope="row">{person.label}</th>
                    <td>
                      {person.terms.length === 0 && <span className="fl-export-target-note">{k('no_term')}</span>}
                      <ul className="fl-pseudonym-terms">
                        {person.terms.map((term) => (
                          <li key={term.id}>
                            <span className="fl-pseudonym-term">{term.term}</span>
                            <button type="button" className="fl-redac-action" disabled={busy} aria-label={k('remove_term', { term: term.term })} onClick={() => run(() => reportsAPI.removePseudonymTerm(caseId, person.id, term.id))}>{k('remove')}</button>
                          </li>
                        ))}
                      </ul>
                      <TermForm label={k('term_field', { label: person.label })} action={k('add')} busy={busy} onAdd={(term) => addTerm(person, term)} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {table.status === 'ready' && <TermForm inputRef={personField} label={k('person_field')} action={k('add_person')} busy={busy} onAdd={(term) => addPerson(term, 'name')} />}
          {table.status === 'ready' && suggestions.accounts.length > 0 && (
            <section className="fl-export-removal-annex" aria-labelledby={`${id}-suggested`}>
              <h3 id={`${id}-suggested`}>{k('suggested')}</h3>
              <ul className="fl-export-removal-list fl-pseudonym-suggestions">
                {suggestions.accounts.map((account) => (
                  <Suggestion
                    key={account}
                    account={account}
                    people={table.people}
                    busy={busy}
                    k={k}
                    onAdd={(person) => (person ? addTerm(person, account) : addPerson(account, kindOf(account)))}
                    onDismiss={() => run(() => reportsAPI.dismissPseudonym(caseId, account))}
                  />
                ))}
              </ul>
              {suggestions.more > 0 && <p className="fl-export-target-note">{k('more_accounts', { count: suggestions.more })}</p>}
            </section>
          )}
          {suggestions.status === 'loading' && <p className="fl-export-target-note" role="status">{k('suggestions_loading')}</p>}
          {suggestions.status === 'error' && (
            <p className="fl-export-target-warning" role="alert">
              {k('suggestions_error')}{' '}
              <button type="button" className="fl-redac-action" onClick={readAccountsAgain}>{k('retry')}</button>
            </p>
          )}
          {suggestions.partial && <p className="fl-export-target-note">{k('suggestions_partial')}</p>}
          <p className="fl-export-target-note">{k('limits')}</p>
        </div>
        {error && <p className="fl-export-target-warning fl-pseudonym-error" role="alert">{k(error)}</p>}
        <div className="fl-modal-footer fl-export-removal-actions">
          <button type="button" className="fl-redac-action" onClick={onClose}>{k('close')}</button>
        </div>
      </div>
    </div>
  );
}
