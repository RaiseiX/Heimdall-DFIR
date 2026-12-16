import { useEffect } from 'react';
import { useTranslation } from 'react-i18next';
import { useToast } from '../ui/Toast';
import { useTimelineStore } from './store/useTimelineStore';

export default function TimelineNotices() {
  const { t } = useTranslation();
  const { toast } = useToast();
  const notice = useTimelineStore(s => s.notice);

  useEffect(() => {
    if (!notice) return;
    const emit = toast[notice.variant] || toast.info;
    emit(t(notice.key));
    useTimelineStore.getState().clearNotice();
  }, [notice, toast, t]);

  return null;
}
