import { useState, useEffect, useCallback, useRef } from 'react';
import { unreadCount as fetchUnreadCount } from '../utils/inboxApi';

export const INBOX_CHANGED_EVENT = 'heimdall:inbox-changed';

export function useInbox(socket) {
  const [unreadCount, setUnreadCount] = useState(0);
  const [latest, setLatest] = useState(null);
  const seq = useRef(0);

  const refresh = useCallback(async () => {
    seq.current += 1;
    const mine = seq.current;
    try {
      const res = await fetchUnreadCount();
      const n = Number(res?.data?.unread_count);
      if (mine === seq.current && Number.isFinite(n) && n >= 0) setUnreadCount(n);
    } catch {
      return;
    }
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  useEffect(() => {
    const onVisible = () => {
      if (document.visibilityState !== 'hidden') refresh();
    };
    document.addEventListener('visibilitychange', onVisible);
    window.addEventListener(INBOX_CHANGED_EVENT, refresh);
    return () => {
      document.removeEventListener('visibilitychange', onVisible);
      window.removeEventListener(INBOX_CHANGED_EVENT, refresh);
    };
  }, [refresh]);

  useEffect(() => {
    if (!socket) return undefined;
    const onNew = (data) => {
      if (!data || typeof data !== 'object') return;
      setUnreadCount((c) => c + 1);
      setLatest({
        id: data.id,
        type: typeof data.type === 'string' ? data.type : null,
        title: typeof data.title === 'string' ? data.title : null,
        severity: typeof data.severity === 'string' ? data.severity : null,
      });
    };
    socket.on('inbox:new', onNew);
    socket.on('connect', refresh);
    return () => {
      socket.off('inbox:new', onNew);
      socket.off('connect', refresh);
    };
  }, [socket, refresh]);

  return { unreadCount, latest, refresh };
}
