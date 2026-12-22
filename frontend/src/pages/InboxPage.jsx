import { useState, useEffect, useCallback, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { Bell, Check, Archive, ArchiveRestore, Circle } from 'lucide-react';
import Button from '../components/ui/Button';
import Spinner from '../components/ui/Spinner';
import EmptyState from '../components/ui/EmptyState';
import Alert from '../components/ui/Alert';
import TabGroup from '../components/ui/TabGroup';
import { INBOX_CHANGED_EVENT } from '../hooks/useInbox';
import {
  listNotifications, markRead, markUnread, archive, unarchive, readAll,
} from '../utils/inboxApi';
import useNomsMention, { auteurMention } from '../components/inbox/useNomsMention';

const KNOWN_TYPES = [
  'ping', 'mention', 'assignment', 'unassignment', 'membership_request', 'membership_decision',
  'evidence_infected', 'job_done', 'job_failed', 'triage_critical', 'report_ready', 'system',
];
const SEVERITY_COLORS = {
  info: 'var(--fl-accent)',
  warning: 'var(--fl-warn)',
  critical: 'var(--fl-danger)',
};
const PAGE_SIZE = 30;

export function isInternalLink(link) {
  return typeof link === 'string'
    && link.startsWith('/')
    && !link.startsWith('//')
    && !link.includes('\\')
    && !/[\u0000-\u001f]/.test(link);
}

function relativeTime(iso, lng, nowLabel) {
  const ms = new Date(iso).getTime();
  if (!Number.isFinite(ms)) return '';
  const diff = Math.round((ms - Date.now()) / 1000);
  const abs = Math.abs(diff);
  if (abs < 45) return nowLabel;
  const fmt = new Intl.RelativeTimeFormat(lng === 'en' ? 'en' : 'fr', { numeric: 'auto' });
  if (abs < 3600) return fmt.format(Math.round(diff / 60), 'minute');
  if (abs < 86400) return fmt.format(Math.round(diff / 3600), 'hour');
  if (abs < 86400 * 30) return fmt.format(Math.round(diff / 86400), 'day');
  return new Date(ms).toLocaleDateString(lng === 'en' ? 'en-GB' : 'fr-FR');
}

function notifyChanged() {
  window.dispatchEvent(new Event(INBOX_CHANGED_EVENT));
}

export default function InboxPage() {
  const { t, i18n } = useTranslation();
  const navigate = useNavigate();
  const [tab, setTab] = useState('unread');
  const [items, setItems] = useState([]);
  const [cursor, setCursor] = useState(null);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState(false);
  const [actionError, setActionError] = useState(false);
  const seq = useRef(0);
  const noms = useNomsMention(items);

  const load = useCallback(async (status) => {
    seq.current += 1;
    const mine = seq.current;
    setLoading(true);
    setError(false);
    try {
      const res = await listNotifications({ status, limit: PAGE_SIZE });
      if (mine !== seq.current) return;
      setItems(Array.isArray(res?.data?.notifications) ? res.data.notifications : []);
      setCursor(res?.data?.next_cursor || null);
    } catch {
      if (mine !== seq.current) return;
      setItems([]);
      setCursor(null);
      setError(true);
    } finally {
      if (mine === seq.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    setActionError(false);
    load(tab);
  }, [tab, load]);

  const loadMore = async () => {
    if (!cursor || loadingMore) return;
    const mine = seq.current;
    setLoadingMore(true);
    try {
      const res = await listNotifications({ status: tab, limit: PAGE_SIZE, before: cursor });
      if (mine !== seq.current) return;
      const more = Array.isArray(res?.data?.notifications) ? res.data.notifications : [];
      setItems((prev) => {
        const known = new Set(prev.map((n) => n.id));
        return [...prev, ...more.filter((n) => !known.has(n.id))];
      });
      setCursor(res?.data?.next_cursor || null);
    } catch {
      setActionError(true);
    } finally {
      setLoadingMore(false);
    }
  };

  const replaceItem = (updated) => {
    if (!updated || updated.id == null) return;
    setItems((prev) => prev.map((n) => (n.id === updated.id ? updated : n)));
  };

  const run = async (call, onDone) => {
    setActionError(false);
    try {
      const res = await call();
      onDone(res?.data);
      notifyChanged();
      return true;
    } catch {
      setActionError(true);
      return false;
    }
  };

  const toggleRead = (n) => run(
    () => (n.read ? markUnread(n.id) : markRead(n.id)),
    (data) => replaceItem(data?.notification || { ...n, read: !n.read }),
  );

  const toggleArchive = (n) => run(
    () => (n.archived || tab === 'archived' ? unarchive(n.id) : archive(n.id)),
    () => setItems((prev) => prev.filter((x) => x.id !== n.id)),
  );

  const markAll = () => run(
    () => readAll({}),
    () => setItems((prev) => prev.map((n) => ({ ...n, read: true }))),
  );

  const open = async (n) => {
    if (!n.read) {
      await run(() => markRead(n.id), (data) => replaceItem(data?.notification || { ...n, read: true }));
    }
    if (isInternalLink(n.link)) navigate(n.link);
  };

  const titreDe = (n, label) => {
    const mention = auteurMention(n);
    if (mention) {
      const nom = noms.get(`${mention.caseId}:${mention.auteurId}`);
      return t('inbox.mentions.report_commentaire', { nom: nom || t('inbox.mentions.inconnu') });
    }
    return typeof n.title === 'string' && n.title ? n.title : label;
  };

  const typeLabel = (type) => (KNOWN_TYPES.includes(type) ? t(`inbox.types.${type}`) : t('inbox.types.unknown'));
  const severityKey = (s) => (SEVERITY_COLORS[s] ? s : 'info');

  const tabs = ['unread', 'all', 'archived'].map((id) => ({ id, label: t(`inbox.tabs.${id}`) }));

  return (
    <div className="p-6" style={{ maxWidth: 880 }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, marginBottom: 12 }}>
        <h1 style={{ fontSize: 'var(--fs-display)', fontWeight: 600, color: 'var(--fl-text)', margin: 0 }}>{t('inbox.title')}</h1>
        <Button size="sm" icon={Check} onClick={markAll} disabled={loading || items.length === 0}>
          {t('inbox.actions.read_all')}
        </Button>
      </div>

      <TabGroup active={tab} onChange={setTab} tabs={tabs} />

      <div style={{ marginTop: 12 }}>
        {actionError && !error && <Alert variant="danger" message={t('inbox.states.action_error')} />}

        {loading && <Spinner full text={t('inbox.states.loading')} />}

        {!loading && error && (
          <div>
            <Alert variant="danger" message={t('inbox.states.error')} />
            <div style={{ marginTop: 8 }}>
              <Button size="sm" onClick={() => load(tab)}>{t('inbox.actions.retry')}</Button>
            </div>
          </div>
        )}

        {!loading && !error && items.length === 0 && (
          <EmptyState icon={Bell} title={t('inbox.states.empty')} subtitle={t('inbox.states.empty_hint')} />
        )}

        {!loading && !error && items.length > 0 && (
          <ul aria-label={t('inbox.a11y.list')} style={{ listStyle: 'none', margin: 0, padding: 0 }}>
            {items.map((n) => {
              const sev = severityKey(n.severity);
              const label = typeLabel(n.type);
              const title = titreDe(n, label);
              return (
                <li
                  key={n.id}
                  data-read={n.read ? 'true' : 'false'}
                  style={{
                    display: 'flex', alignItems: 'flex-start', gap: 10, padding: '10px 4px',
                    borderBottom: '1px solid var(--fl-border)', opacity: n.read ? 0.7 : 1,
                  }}
                >
                  <Circle
                    size={9}
                    fill={SEVERITY_COLORS[sev]}
                    style={{ color: SEVERITY_COLORS[sev], flexShrink: 0, marginTop: 6 }}
                    aria-label={t(`inbox.severity.${sev}`)}
                    role="img"
                  />
                  <button
                    type="button"
                    data-open
                    onClick={() => open(n)}
                    aria-label={t('inbox.a11y.open', { title })}
                    style={{ flex: 1, minWidth: 0, textAlign: 'left', background: 'none', border: 'none', cursor: 'pointer', padding: 0, color: 'var(--fl-text)' }}
                  >
                    <div style={{ fontSize: 'var(--fs-lg)', fontWeight: n.read ? 400 : 600, overflowWrap: 'anywhere' }}>{title}</div>
                    {typeof n.body === 'string' && n.body && (
                      <div style={{ fontSize: 'var(--fs-md)', color: 'var(--fl-dim)', overflowWrap: 'anywhere' }}>{n.body}</div>
                    )}
                    <div style={{ fontSize: 'var(--fs-base)', color: 'var(--fl-muted)', marginTop: 2 }}>
                      {label}
                      {' · '}
                      {t(`inbox.severity.${sev}`)}
                      {' · '}
                      {relativeTime(n.created_at, i18n.language, t('inbox.time.now'))}
                      {n.case_id ? ` · ${t('inbox.labels.case', { id: String(n.case_id) })}` : ''}
                    </div>
                  </button>
                  <div style={{ display: 'flex', gap: 4, flexShrink: 0 }}>
                    <Button
                      size="xs"
                      variant="ghost"
                      icon={Check}
                      ariaLabel={n.read ? t('inbox.actions.mark_unread') : t('inbox.actions.mark_read')}
                      title={n.read ? t('inbox.actions.mark_unread') : t('inbox.actions.mark_read')}
                      onClick={() => toggleRead(n)}
                    />
                    <Button
                      size="xs"
                      variant="ghost"
                      icon={tab === 'archived' || n.archived ? ArchiveRestore : Archive}
                      ariaLabel={tab === 'archived' || n.archived ? t('inbox.actions.unarchive') : t('inbox.actions.archive')}
                      title={tab === 'archived' || n.archived ? t('inbox.actions.unarchive') : t('inbox.actions.archive')}
                      onClick={() => toggleArchive(n)}
                    />
                  </div>
                </li>
              );
            })}
          </ul>
        )}

        {!loading && !error && cursor && (
          <div style={{ marginTop: 12, textAlign: 'center' }}>
            <Button size="sm" loading={loadingMore} onClick={loadMore}>{t('inbox.actions.load_more')}</Button>
          </div>
        )}
      </div>
    </div>
  );
}
