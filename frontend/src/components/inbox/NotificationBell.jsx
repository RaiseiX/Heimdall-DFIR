import { Bell } from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { useInbox } from '../../hooks/useInbox';

const BUTTON_STYLE = {
  position: 'relative', background: 'none', border: 'none', cursor: 'pointer',
  padding: 5, borderRadius: 4, color: 'var(--fl-dim)', display: 'flex', alignItems: 'center',
};

const BADGE_STYLE = {
  position: 'absolute', top: -2, right: -4, minWidth: 14, height: 14, padding: '0 3px',
  borderRadius: 7, background: 'var(--fl-danger)', color: '#fff',
  fontSize: 'var(--fs-xs)', fontWeight: 700, lineHeight: '14px', textAlign: 'center',
};

export default function NotificationBell({ socket }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const { unreadCount, latest } = useInbox(socket);

  const badge = unreadCount > 99 ? '99+' : String(unreadCount);
  const label = unreadCount > 0
    ? t('inbox.a11y.bell_unread', { count: unreadCount })
    : t('inbox.a11y.bell');
  const announce = latest
    ? (latest.title ? t('inbox.a11y.new_notification', { title: latest.title }) : t('inbox.a11y.new_notification_generic'))
    : '';

  return (
    <>
      <button type="button" aria-label={label} title={t('inbox.title')} onClick={() => navigate('/inbox')} style={BUTTON_STYLE}>
        <Bell size={13} aria-hidden="true" />
        {unreadCount > 0 && <span aria-hidden="true" style={BADGE_STYLE}>{badge}</span>}
      </button>
      <span className="sr-only" aria-live="polite" role="status">{announce}</span>
    </>
  );
}
