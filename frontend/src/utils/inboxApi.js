import api from './api';

export function listNotifications({ status = 'unread', limit, before } = {}) {
  const params = { status };
  if (limit != null) params.limit = limit;
  if (before) params.before = before;
  return api.get('/inbox/notifications', { params });
}

export function unreadCount() {
  return api.get('/inbox/unread-count');
}

export function markRead(id) {
  return api.post(`/inbox/notifications/${encodeURIComponent(id)}/read`);
}

export function markUnread(id) {
  return api.post(`/inbox/notifications/${encodeURIComponent(id)}/unread`);
}

export function archive(id) {
  return api.post(`/inbox/notifications/${encodeURIComponent(id)}/archive`);
}

export function unarchive(id) {
  return api.post(`/inbox/notifications/${encodeURIComponent(id)}/unarchive`);
}

export function readAll({ case_id } = {}) {
  const body = {};
  if (case_id) body.case_id = case_id;
  return api.post('/inbox/notifications/read-all', body);
}
