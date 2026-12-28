import { useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { reportsAPI } from '../../../utils/api';
import { SECTION_REFUSED } from '../reportGeneration';
import { useSectionLabel } from '../sections/sectionTitles';
import { interimSectionOf, isEmptyProposal, omittedCount, removeInterimSection, writeInterimSection } from './interimSection';
import './interim.css';

const REFUSALS = ['pending_suggestions', 'unvalidated_ai', 'previous_interim_unreadable', 'unsaved_changes', 'rate_limited'];
// The server checks the text it received, which arrives shortly after the edit.
const CHECK_DELAY_MS = 1500;
export const interimDate = (iso) => String(iso).slice(0, 10);

export default function InterimPanel({ caseId, doc, last, editable, onMessage }) {
  const { t } = useTranslation();
  const k = (key, o) => t(`casedetail.report_interim.${key}`, o);
  const sectionLabel = useSectionLabel();
  const [busy, setBusy] = useState(false);
  const [asking, setAsking] = useState(null);
  const [error, setError] = useState('');
  const [left, setLeft] = useState(0);
  const root = useRef(null);
  const nextFocus = useRef(null);
  const timer = useRef(null);
  const canWrite = useRef(editable);
  canWrite.current = editable;
  // Each answer replaces the button that was used, which would drop the focus.
  useEffect(() => {
    if (!nextFocus.current || busy) return;
    const target = nextFocus.current.map((name) => root.current?.querySelector(`[data-interim-action="${name}"]`)).find(Boolean);
    nextFocus.current = null;
    target?.focus();
  }, [asking, busy]);
  useEffect(() => () => clearTimeout(timer.current), []);
  const checkSoon = () => {
    clearTimeout(timer.current);
    timer.current = setTimeout(() => last.reload?.(), CHECK_DELAY_MS);
  };
  const ask = (question) => {
    nextFocus.current = ['keep'];
    setAsking(question);
  };
  const { present, source } = interimSectionOf(doc);
  if (!last) return null;
  const reference = { number: last.number, date: interimDate(last.created_at) };

  const refused = present && SECTION_REFUSED.includes(last.section) ? last.section : null;

  const prepare = async () => {
    nextFocus.current = ['prepare_again', 'prepare'];
    setAsking(null);
    setBusy(true);
    setError('');
    try {
      const { data } = await reportsAPI.interimChanges(caseId);
      // The review can start while the server compares.
      if (!canWrite.current) { setError(k('error_locked')); return; }
      writeInterimSection(doc, data, {
        title: k('section_title', { number: data.source.number, date: interimDate(data.source.created_at) }),
        heading: (group) => k(`group_${group}`),
        sectionLabel,
        changed: (section, value) => k('line_changed', { section, value }),
        removed: (section) => k('line_removed', { section }),
        before: (value) => k('line_before', { value }),
        ioc: (value, type) => k('line_ioc', { value, type: t(`iocs.types.${type}`, { defaultValue: type }) }),
        nothing: k('nothing'),
      });
      const omitted = omittedCount(data);
      const empty = Boolean(omitted) && isEmptyProposal(data);
      setLeft(empty ? 0 : omitted);
      if (empty) setError(k('error_none_listed', { count: omitted, n: omitted }));
      else onMessage({ texte: k('prepared') });
      checkSoon();
    } catch (e) {
      const code = e?.response?.data?.code;
      setError(k(REFUSALS.includes(code) ? `error_${code}` : 'error'));
    } finally {
      setBusy(false);
    }
  };

  const remove = () => {
    setAsking(null);
    if (!canWrite.current) return;
    nextFocus.current = ['prepare'];
    removeInterimSection(doc);
    setLeft(0);
    setError('');
    checkSoon();
    onMessage({ texte: k('removed') });
  };

  const action = (name, onClick) => <button key={name} type="button" className="fl-redac-action" data-interim-action={name} disabled={busy} onClick={onClick}>{k(name, reference)}</button>;

  return (
    <div ref={root} className="fl-interim" role="group" aria-label={k('name')}>
      {!present && <p>{k('intro', reference)}</p>}
      {present && source !== last.number && <p className="fl-interim-warning">{k('outdated', reference)}</p>}
      {present && source === last.number && <p>{k('proposed')}</p>}
      {present && left > 0 && <p>{k('left_out', { count: left, n: left })}</p>}
      {refused && <p className="fl-interim-warning" role="status">{k(`section_${refused}`, { line: last.line || '…' })}</p>}
      {asking ? (
        <>
          <p>{k(`ask_${asking}`)}</p>
          {action(`confirm_${asking}`, asking === 'replace' ? prepare : remove)}
          {action('keep', () => { nextFocus.current = asking === 'replace' ? ['prepare_again'] : ['remove']; setAsking(null); })}
        </>
      ) : editable && (
        <>
          {present ? action('prepare_again', () => ask('replace')) : action('prepare', prepare)}
          {present && action('remove', () => ask('remove'))}
        </>
      )}
      {refused && !asking && last.reload && action('check_again', last.reload)}
      {busy && <p role="status">{k('preparing')}</p>}
      {error && <p className="fl-interim-error" role="alert">{error}</p>}
    </div>
  );
}
