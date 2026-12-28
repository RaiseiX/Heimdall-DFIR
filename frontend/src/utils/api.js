import axios from 'axios';
import { shouldDestroySession } from './session';
import { sessionExit } from './sessionExit';

const api = axios.create({
  baseURL: '/api',
  headers: { 'Content-Type': 'application/json' }
});

api.interceptors.request.use((config) => {
  const token = localStorage.getItem('heimdall_token');
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});

let _refreshing = null;
let _unavailable = false;

export const SERVICE_UNAVAILABLE_EVENT = 'heimdall:service-unavailable';

const currentTokens = () => localStorage.getItem('heimdall_token');

function withRefreshLock(fn) {
  if (typeof navigator !== 'undefined' && navigator.locks?.request) {
    return navigator.locks.request('heimdall-refresh', fn);
  }
  return fn();
}

const _forceLogout = () => {
  sessionExit.end('expired');
};

export function refreshSession() {
  const before = localStorage.getItem('heimdall_refresh_token');
  if (!before) return Promise.reject(new Error('no_refresh_token'));
  if (!_refreshing) {
    _refreshing = withRefreshLock(async () => {
      const sent = localStorage.getItem('heimdall_refresh_token');
      if (!sent) throw new Error('no_refresh_token');
      if (sent !== before) return currentTokens();
      try {
        const { data } = await api.post('/auth/refresh', { refreshToken: sent });
        localStorage.setItem('heimdall_token', data.token);
        if (data.refreshToken) localStorage.setItem('heimdall_refresh_token', data.refreshToken);
        return data.token;
      } catch (err) {
        if (shouldDestroySession(err)) {
          const now = localStorage.getItem('heimdall_refresh_token');
          if (now && now !== sent) return currentTokens();
          _forceLogout();
        }
        throw err;
      }
    }).finally(() => { _refreshing = null; });
  }
  return _refreshing;
}

function bearerOf(config) {
  const h = config?.headers?.Authorization;
  return typeof h === 'string' ? h.replace(/^Bearer /, '') : null;
}

api.interceptors.response.use(
  (response) => {
    _unavailable = false;
    return response;
  },
  async (error) => {
    const orig = error.config;
    if (error.response?.status === 503 && error.response?.data?.code === 'session_indisponible') {
      if (!_unavailable) {
        _unavailable = true;
        window.dispatchEvent(new Event(SERVICE_UNAVAILABLE_EVENT));
      }
      return Promise.reject(error);
    }
    if (orig?.url?.includes('/auth/logout') || orig?.url?.includes('/auth/refresh')) {
      return Promise.reject(error);
    }
    if (error.response?.status === 401 && orig?.url?.includes('/auth/login')) {
      return Promise.reject(error);
    }
    if (error.response?.status === 401 && !orig._replayed) {
      const current = currentTokens();
      const sent = bearerOf(orig);
      if (current && sent && sent !== current) {
        orig._replayed = true;
        orig.headers.Authorization = `Bearer ${current}`;
        return api(orig);
      }
    }
    if (error.response?.status === 401 && !orig._retry) {
      orig._retry = true;
      const refreshToken = localStorage.getItem('heimdall_refresh_token');
      if (refreshToken) {
        try {
          const token = await refreshSession();
          orig.headers.Authorization = `Bearer ${token}`;
          return api(orig);
        } catch (refreshError) {
          return Promise.reject(error);
        }
      }
      _forceLogout();
    }
    return Promise.reject(error);
  }
);

export default api;

export const authAPI = {
  login:   (data)         => api.post('/auth/login', data),
  me:      ()             => api.get('/auth/me'),
  register:(data)         => api.post('/auth/register', data),
  refresh: (refreshToken) => api.post('/auth/refresh', { refreshToken }),
  logout:  (refreshToken) => api.post('/auth/logout', { refresh_token: refreshToken }),
};

export const adminAPI = {
  health:           ()           => api.get('/admin/health'),
  reportSigning:    ()           => api.get('/admin/report-signing'),
  listBackups:      ()           => api.get('/admin/backups'),
  backupStatus:     ()           => api.get('/admin/backups/status'),
  triggerBackup:    ()           => api.post('/admin/backups/trigger'),
  downloadBackup:   (filename)   => `/api/admin/backups/${encodeURIComponent(filename)}`,
  getSchedule:      ()           => api.get('/admin/backups/schedule'),
  setSchedule:      (cron)       => api.post('/admin/backups/schedule', { cron }),
  deleteSchedule:   ()           => api.delete('/admin/backups/schedule'),
  dockerContainers: ()           => api.get('/admin/docker/containers'),
  jobs:             (params)     => api.get('/admin/jobs', { params }),
  accessLogs:       (params)     => api.get('/admin/access-logs', { params }),
  serverLogs:       (params)     => api.get('/admin/logs', { params }),
  aiConfig:         ()           => api.get('/admin/ai/config'),
  aiProviders:      ()           => api.get('/admin/ai/providers'),
  createAiProvider: (data)       => api.post('/admin/ai/providers', data),
  updateAiProvider: (id, data)   => api.put(`/admin/ai/providers/${encodeURIComponent(id)}`, data),
  deleteAiProvider: (id)         => api.delete(`/admin/ai/providers/${encodeURIComponent(id)}`),
};

export const casesAPI = {
  list: (params) => api.get('/cases', { params }),
  get: (id) => api.get(`/cases/${id}`),
  create: (data) => api.post('/cases', data),
  update: (id, data) => api.put(`/cases/${id}`, data),
  stats: () => api.get('/cases/stats/dashboard'),
  assignableUsers: () => api.get('/cases/assignable-users'),
  assignees: (id) => api.get(`/cases/${id}/assignees`),
  assignUser: (id, userId) => api.post(`/cases/${id}/assignees`, { user_id: userId }),
  unassignUser: (id, userId) => api.delete(`/cases/${id}/assignees/${userId}`),
  audit: (id, params) => api.get(`/cases/${id}/audit`, { params }),
  hardDelete: (id, confirmation) => api.delete(`/cases/${id}/hard-delete`, { data: { confirmation } }),
  runTriage: (id) => api.post(`/cases/${id}/triage`),
  getTriage: (id) => api.get(`/cases/${id}/triage`),
  lateralMovement: (id) => api.get(`/cases/${id}/lateral-movement`),
  deadlines:   () => api.get('/cases/deadlines'),
  leaderboard: () => api.get('/cases/leaderboard'),
  exportAnonymized: (id) => api.get(`/cases/${id}/export/anonymized`, { responseType: 'blob' }),
  riskScore: (id) => api.get(`/cases/${id}/risk-score`),
  timeStats: (id) => api.get(`/cases/${id}/time`),
  aiSettings: (id) => api.get(`/cases/${id}/ai-settings`),
  updateAiSettings: (id, body) => api.put(`/cases/${id}/ai-settings`, body),
};

export const attributionAPI = {
  getCaseAttribution: (caseId) => api.get(`/attribution/${caseId}`),
};

export const detectionsAPI = {
  timestomping:    (id, params) => api.get(`/cases/${id}/detections/timestomping`,    { params }),
  doubleExt:       (id)         => api.get(`/cases/${id}/detections/double-ext`),
  beaconing:       (id, params) => api.get(`/cases/${id}/detections/beaconing`,       { params }),
  persistence:     (id)         => api.get(`/cases/${id}/detections/persistence`),
  sysmonBehavior:  (id)         => api.get(`/cases/${id}/detections/sysmon-behavior`),
  antiForensic:    (id)         => api.get(`/cases/${id}/detections/anti-forensic`),
  executionAnomaly:(id)         => api.get(`/cases/${id}/detections/execution-anomaly`),
  attackTechniques:(id)         => api.get(`/cases/${id}/detections/attack-techniques`),
  vulnDrivers:     (id)         => api.get(`/cases/${id}/detections/vuln-drivers`, { timeout: 120_000 }),
  exceptions:      (id)         => api.get(`/cases/${id}/detections/exceptions`),
  addException:    (id, data)   => api.post(`/cases/${id}/detections/exceptions`, data),
  deleteException: (id, exId)   => api.delete(`/cases/${id}/detections/exceptions/${exId}`),
};

export const evidenceAPI = {
  list: (caseId) => api.get(`/evidence/${caseId}`),
  upload: (caseId, formData, onUploadProgress) => api.post(`/evidence/${caseId}/upload`, formData, { headers: { 'Content-Type': 'multipart/form-data' }, onUploadProgress }),
  highlight: (id) => api.put(`/evidence/${id}/highlight`),
  delete: (id) => api.delete(`/evidence/${id}`),
  deletionPreview: (id) => api.get(`/evidence/${id}/deletion-preview`),
  hex: (id, offset, length) => api.get(`/evidence/${id}/hex`, { params: { offset, length } }),
  strings: (id, minLength) => api.get(`/evidence/${id}/strings`, { params: { min_length: minLength } }),
  comments: (id) => api.get(`/evidence/${id}/comments`),
  addComment: (id, content) => api.post(`/evidence/${id}/comments`, { content }),
};

export const integrityAPI = {
  list: (caseId) => api.get(`/cases/${caseId}/integrity-checks`),
  start: (caseId, evidenceId) => api.post(`/cases/${caseId}/integrity-checks`, evidenceId ? { evidenceId } : {}),
};

export const timelineAPI = {
  list: (caseId, params) => api.get(`/timeline/${caseId}`, { params }),
  create: (caseId, data) => api.post(`/timeline/${caseId}`, data),
};

export const iocsAPI = {
  hashMatches: (caseId) => api.get(`/iocs/${caseId}/hash-matches`),
  list: (caseId, params) => api.get(`/iocs/${caseId}`, { params }),
  create: (caseId, data) => api.post(`/iocs/${caseId}`, data),
  searchGlobal: (q, type) => api.get('/iocs/search/global', { params: { q, type } }),
  enrich: (id) => api.post(`/iocs/${id}/enrich`),
  enrichCase: (caseId) => api.post(`/iocs/enrich-case/${caseId}`),
  exportStix: (caseId) => api.get(`/iocs/export-stix/${caseId}`, { responseType: 'blob' }),
  crossCase: (value) => api.get('/iocs/cross-case', { params: { value } }),
  crossCases: (value) => api.get(`/iocs/${encodeURIComponent(value)}/cross-cases`),
  topShared: () => api.get('/iocs/top-shared'),
  confirmIOC: (id, data) => api.post(`/iocs/${id}/confirm`, data),
  remove: (id) => api.delete(`/iocs/${id}`),
  internalIntel: (params) => api.get('/iocs/internal-intel', { params }),
  importStix: (caseId, bundles) => api.post(`/iocs/${caseId}/import-stix`, { bundles }),

  quickEnrich: (value, type) => api.get('/iocs/quick-enrich', { params: { value, type } }),
};

export const networkAPI = {
  list: (caseId, params) => api.get(`/network/${caseId}`, { params }),
  create: (caseId, data) => api.post(`/network/${caseId}`, data),
  stats: (caseId) => api.get(`/network/${caseId}/stats`),
  graph: (caseId, evidenceId) => api.get(`/network/${caseId}/graph`, evidenceId ? { params: { evidence_id: evidenceId } } : {}),
  graphData: (caseId, params) => api.get(`/network/${caseId}/graph-data`, { params }),
  nodeEvents: (caseId, nodeId, params) => api.get(`/network/${caseId}/graph-data/events`, { params: { node_id: nodeId, ...params } }),
  importCsv: (caseId, file) => {
    const form = new FormData();
    form.append('file', file);
    return api.post(`/network/${caseId}/import-csv`, form, { headers: { 'Content-Type': 'multipart/form-data' } });
  },
  dgaAnalysis:     (caseId)        => api.get(`/network/${caseId}/dga-analysis`),
  beacons:         (caseId, params) => api.get(`/network/${caseId}/beacons`, { params }),
  analytics:       (caseId)         => api.get(`/network/${caseId}/analytics`),
  authGraph:       (caseId, evidenceId, { services = false } = {}) =>
    api.get(`/network/${caseId}/auth-graph`, { params: { evidence_id: evidenceId, ...(services ? { services: 1 } : {}) } }),
  getAnnotations:        (caseId)       => api.get(`/network/${caseId}/annotations`),
  saveAnnotations:       (caseId, data) => api.put(`/network/${caseId}/annotations`, data),
  saveGlobalAnnotations: (caseId, data) => api.put(`/network/${caseId}/annotations/global`, data),
  globalGraph:           (caseId)       => api.get(`/network/${caseId}/global-graph`),
  register:              (caseId)       => api.get(`/network/${caseId}/register`),
};

export const parsersAPI = {
  available: () => api.get('/parsers/available'),
  run: (data) => api.post('/parsers/run', data),
  results: (caseId) => api.get(`/parsers/results/${caseId}`),
  resultData: (resultId, params) => api.get(`/parsers/result/${resultId}/data`, { params }),
  resultTypes: (resultId) => api.get(`/parsers/result/${resultId}/types`),
  deleteResult: (resultId) => api.delete(`/parsers/results/${resultId}`),
  exportResultCsv: (resultId) => api.get(`/parsers/result/${resultId}/export/csv`, { responseType: 'blob' }),
  status: (caseId, evidenceId) => api.get(`/parsers/status/${caseId}/${evidenceId}`),
  coverage: (caseId, params) => api.get(`/parsers/coverage/${caseId}`, { params }),
};

export const reportsAPI = {
  generate: (caseId, opts = {}) => api.post(`/reports/${caseId}/generate`, typeof opts === 'string' ? { templateId: opts } : (opts || {})),
  apercu: (caseId, opts = {}) => api.post(`/reports/${caseId}/generate`, { ...(opts || {}), apercu: true }, { responseType: 'blob' }),
  aiDraft: (caseId, opts = {}) => api.post(`/reports/${caseId}/ai-draft`, opts || {}),
  aiFill: (caseId, opts = {}) => api.post(`/reports/${caseId}/ai-fill`, opts || {}),
  aiFillAppliquer: (caseId, jeton, body) => api.post(`/reports/${caseId}/ai-fill/${encodeURIComponent(jeton)}`, body),
  list: (caseId) => api.get(`/reports/${caseId}`),
  rechercherMentions: (caseId, { q, types, limite, curseur, signal } = {}) => {
    const params = { q };
    if (Array.isArray(types) && types.length) params.types = types.join(',');
    if (limite) params.limite = limite;
    if (curseur) params.curseur = curseur;
    return api.get(`/reports/${caseId}/mentions/recherche`, { params, signal });
  },
  resoudreMentions: (caseId, mentions) => api.post(`/reports/${caseId}/mentions/resolution`, { mentions }),
  candidatsSource: (caseId, { type, q, limite, signal } = {}) => {
    const params = { type };
    if (q) params.q = q;
    if (limite) params.limite = limite;
    return api.get(`/reports/${encodeURIComponent(caseId)}/liens/candidats`, { params, signal });
  },
  resoudreSources: (caseId, refs) => api.post(`/reports/${encodeURIComponent(caseId)}/liens/resolution`, { refs }),
  verifierTermes: (caseId, termes, opts = {}) => api.post(`/reports/${encodeURIComponent(caseId)}/coherence/termes`, { termes }, { signal: opts.signal }),
  couverture: (caseId, opts = {}) => api.get(`/reports/${encodeURIComponent(caseId)}/couverture`, { signal: opts.signal }),
  ecarterCouverture: (caseId, { type, id, raison }) => api.post(`/reports/${encodeURIComponent(caseId)}/couverture/ecarts`, { type, id, raison }),
  retirerEcart: (caseId, type, id) => api.delete(`/reports/${encodeURIComponent(caseId)}/couverture/ecarts/${encodeURIComponent(type)}/${encodeURIComponent(id)}`),
  verificationFinale: (caseId, target) => {
    const url = `/reports/${encodeURIComponent(caseId)}/verification-finale`;
    const params = { ...(target?.audience ? { audience: target.audience } : {}), ...(target?.tlp ? { tlp: target.tlp } : {}) };
    return Object.keys(params).length ? api.get(url, { params }) : api.get(url);
  },
  interim: (caseId) => api.get(`/reports/${encodeURIComponent(caseId)}/interim`),
  interimChanges: (caseId) => api.get(`/reports/${encodeURIComponent(caseId)}/interim/changes`),
  pseudonymSummary: (caseId) => api.get(`/reports/${encodeURIComponent(caseId)}/pseudonyms/summary`),
  pseudonyms: (caseId) => api.get(`/reports/${encodeURIComponent(caseId)}/pseudonyms`),
  pseudonymSuggestions: (caseId) => api.get(`/reports/${encodeURIComponent(caseId)}/pseudonyms/suggestions`),
  addPseudonym: (caseId, terms) => api.post(`/reports/${encodeURIComponent(caseId)}/pseudonyms`, { terms }),
  addPseudonymTerm: (caseId, personId, term) => api.post(`/reports/${encodeURIComponent(caseId)}/pseudonyms/${encodeURIComponent(personId)}/terms`, term),
  removePseudonymTerm: (caseId, personId, termId) => api.delete(`/reports/${encodeURIComponent(caseId)}/pseudonyms/${encodeURIComponent(personId)}/terms/${encodeURIComponent(termId)}`),
  dismissPseudonym: (caseId, term) => api.post(`/reports/${encodeURIComponent(caseId)}/pseudonyms/dismissals`, { term }),
  audienceTemplates: (caseId) => api.get(`/reports/templates/cases/${encodeURIComponent(caseId)}/audiences`),
  setAudienceTemplates: (caseId, body) => api.put(`/reports/templates/cases/${encodeURIComponent(caseId)}/audiences`, body),
  revue: (caseId, opts = {}) => api.get(`/reports/${encodeURIComponent(caseId)}/revue`, { signal: opts.signal }),
  transitionRevue: (caseId, corps) => api.post(`/reports/${encodeURIComponent(caseId)}/revue/transitions`, corps),
  relecteursRevue: (caseId, opts = {}) => api.get(`/reports/${encodeURIComponent(caseId)}/revue/relecteurs`, { signal: opts.signal }),
  journalRevue: (caseId, opts = {}) => api.get(`/reports/${encodeURIComponent(caseId)}/revue/journal`, { signal: opts.signal }),
  suggestions: (caseId, opts = {}) => api.get(`/reports/${encodeURIComponent(caseId)}/suggestions`, { params: { ...(opts.limite ? { limite: opts.limite } : {}), ...(opts.apres ? { apres: opts.apres } : {}) }, signal: opts.signal }),
  deciderSuggestions: (caseId, corps) => api.post(`/reports/${encodeURIComponent(caseId)}/suggestions/decisions`, corps),
  commentaires: (caseId, opts = {}) => api.get(`/reports/${encodeURIComponent(caseId)}/commentaires`, { signal: opts.signal }),
  creerCommentaire: (caseId, corps) => api.post(`/reports/${encodeURIComponent(caseId)}/commentaires`, corps),
  repondreCommentaire: (caseId, id, corps) => api.post(`/reports/${encodeURIComponent(caseId)}/commentaires/${encodeURIComponent(id)}/reponses`, { corps }),
  modifierCommentaire: (caseId, id, corps) => api.patch(`/reports/${encodeURIComponent(caseId)}/commentaires/${encodeURIComponent(id)}`, corps),
  supprimerCommentaire: (caseId, id) => api.delete(`/reports/${encodeURIComponent(caseId)}/commentaires/${encodeURIComponent(id)}`),
  personnesCommentaires: (caseId, opts = {}) => api.get(`/reports/${encodeURIComponent(caseId)}/commentaires/personnes`, { params: opts.ids ? { ids: opts.ids.join(',') } : opts.q ? { q: opts.q } : {}, signal: opts.signal }),
  figerBloc: (caseId, corps, opts = {}) => api.post(`/reports/${encodeURIComponent(caseId)}/blocs/fige`, corps, { signal: opts.signal }),
  releverAnalyse: (caseId, corps, opts = {}) => api.post(`/reports/${encodeURIComponent(caseId)}/analyses/releve`, corps, { signal: opts.signal }),
  lireAnalyse: (caseId, id, opts = {}) => api.get(`/reports/${encodeURIComponent(caseId)}/analyses/${encodeURIComponent(id)}`, { signal: opts.signal }),
  fraicheurBlocs: (caseId, blocs, opts = {}) => api.post(`/reports/${encodeURIComponent(caseId)}/blocs/fraicheur`, { blocs }, { signal: opts.signal }),
  envoyerImage: (caseId, blob, origine) => api.post(`/reports/${encodeURIComponent(caseId)}/images`, blob, { headers: { 'Content-Type': blob.type, 'X-Image-Origine': origine }, transformRequest: [(corps) => corps] }),
  lireImage: (caseId, sha256, opts = {}) => api.get(`/reports/${encodeURIComponent(caseId)}/images/${encodeURIComponent(sha256)}`, { responseType: 'blob', signal: opts.signal }),
  download: (id) => api.get(`/reports/download/${id}`, { responseType: 'blob' }),
  packages: (caseId) => api.get(`/reports/${encodeURIComponent(caseId)}/packages`),
  createPackage: (caseId, reportId) => api.post(`/reports/${encodeURIComponent(caseId)}/packages/${encodeURIComponent(reportId)}`),
  downloadPackage: (caseId, reportId) => api.get(`/reports/${encodeURIComponent(caseId)}/packages/${encodeURIComponent(reportId)}`, { responseType: 'blob' }),

  listTemplates: (params) => api.get('/reports/templates', params ? { params } : undefined),
  createTemplate: (data) => api.post('/reports/templates', data),
  updateTemplate: (id, data) => api.put(`/reports/templates/${id}`, data),
  deleteTemplate: (id) => api.delete(`/reports/templates/${id}`),
  styleAffaire: (caseId) => api.get(`/reports/templates/affaires/${encodeURIComponent(caseId)}/style`),
  modeleResolu: (caseId) => api.get(`/reports/templates/affaires/${encodeURIComponent(caseId)}/resolu`),
  revisionsModele: (templateId, params) => api.get(`/reports/templates/${encodeURIComponent(templateId)}/revisions`, params ? { params } : undefined),
  choisirModeleRapport: (caseId, revisionId) => api.put(`/reports/templates/affaires/${encodeURIComponent(caseId)}/rapport`, { revision_id: revisionId }),
  police: (fichier, v) => api.get(`/reports/templates/polices/${encodeURIComponent(fichier)}`, { params: { v }, responseType: 'arraybuffer' }),
  bookmarkNarrative: (caseId) => api.post(`/reports/${caseId}/bookmark-narrative`),

  historique: (caseId, params = {}) => api.get(`/reports/${caseId}/historique`, { params }),
  historiqueRejeu: (caseId, seq) => api.get(`/reports/${caseId}/historique/rejeu`, { params: { seq } }),
  versions: (caseId, params) => (params ? api.get(`/reports/${caseId}/versions`, { params }) : api.get(`/reports/${caseId}/versions`)),
  creerVersion: (caseId, libelle) => api.post(`/reports/${caseId}/versions`, { libelle }),
  comparerVersions: (caseId, de, a) => api.get(`/reports/${caseId}/versions/comparer`, { params: { de, a } }),
  version: (caseId, versionId) => api.get(`/reports/${caseId}/versions/${encodeURIComponent(versionId)}`),
  verifierVersion: (caseId, versionId) => api.get(`/reports/${caseId}/versions/${encodeURIComponent(versionId)}/verifier`),
  restaurerVersion: (caseId, versionId, body) => api.post(`/reports/${caseId}/versions/${encodeURIComponent(versionId)}/restaurer`, body),
  attribution: (caseId, versionId) => api.get(`/reports/${caseId}/attribution`, { params: versionId && versionId !== 'courant' ? { version: versionId } : {} }),
};

export const notebookAPI = {
  get:  (caseId)          => api.get(`/notebook/${caseId}`),
  save: (caseId, content) => api.put(`/notebook/${caseId}`, { content }),
  append: (caseId, content) => api.post(`/notebook/${caseId}/append`, { content }),
};

export const usersAPI = {
  list: () => api.get('/users'),
  me: () => api.get('/users/me'),
  update: (id, data) => api.put(`/users/${id}`, data),
  delete: (id) => api.delete(`/users/${id}`),
  changePassword: (id, password) => api.put(`/users/${id}/password`, { password }),
  audit: (params) => api.get('/users/audit', { params }),
  updatePreferences: (prefs) => api.patch('/users/me/preferences', prefs),
  tokens:      ()     => api.get('/users/me/tokens'),
  createToken: (name) => api.post('/users/me/tokens', { name }),
  revokeToken: (id)   => api.delete(`/users/me/tokens/${id}`),
  sessions:    ()     => api.get('/users/me/sessions'),
  revokeAllSessions: () => api.post('/users/me/sessions/revoke-all'),
  verifyAudit: () => api.get('/users/audit/verify'),
};

export const collectionAPI = {
  import: (caseId, formData, onUploadProgress) => api.post(`/collection/${caseId}/import`, formData, { headers: { 'Content-Type': 'multipart/form-data' }, onUploadProgress }),
  parse: (caseId, data) => api.post(`/collection/${caseId}/parse`, data),
  parseProgress: (caseId) => api.get(`/collection/${caseId}/parse-progress`),
  parseLog: (caseId) => api.get(`/collection/${caseId}/parse-log`),
  timelineHistogram: (caseId, buckets = 48) => api.get(`/collection/${caseId}/timeline-histogram`, { params: { buckets } }),
  rdpCacheList: (caseId) => api.get(`/collection/${caseId}/rdp-cache`),
  rdpCacheImage: (caseId, name) => api.get(`/collection/${caseId}/rdp-cache/${name}`, { responseType: 'blob' }),
  timeline: (caseId, params) => api.get(`/collection/${caseId}/timeline`, { params }),
  timelineRawKeys: (caseId, artifactType) =>
    api.get(`/collection/${caseId}/timeline/raw-keys`, { params: { artifact_type: artifactType } }),
  processes: (caseId, evidenceId) =>
    api.get(`/collection/${caseId}/processes`, { params: { evidence_id: evidenceId } }),
  processFileCounts: (caseId, evidenceId) =>
    api.get(`/collection/${caseId}/processes`, { params: { evidence_id: evidenceId, with: 'counts' } }),
  windowsProcesses: (caseId, evidenceId) =>
    api.get(`/collection/${caseId}/processes`, { params: { evidence_id: evidenceId, with: 'windows' } }),
  processFiles: (caseId, evidenceId, pid) =>
    api.get(`/collection/${caseId}/processes`, { params: { evidence_id: evidenceId, with: 'files', pid } }),
  processDossier: (caseId, evidenceId, pid, chemin, fenetre) =>
    api.get(`/collection/${caseId}/processes`, { params: {
      evidence_id: evidenceId, with: 'dossier', pid, path: chemin,
      ...(fenetre?.from ? { from: fenetre.from } : {}),
      ...(fenetre?.to ? { to: fenetre.to } : {}),
    } }),
  processEvents: (caseId, evidenceId, pid, name, fenetre) =>
    api.get(`/collection/${caseId}/processes`, { params: {
      evidence_id: evidenceId, with: 'events', pid, name,
      ...(fenetre?.from ? { from: fenetre.from } : {}),
      ...(fenetre?.to ? { to: fenetre.to } : {}),
    } }),
  detectionsSummary: (caseId) => api.get(`/collection/${caseId}/detections/summary`),
  record: (caseId, index) => api.get(`/collection/${caseId}/record/${index}`),
  runHayabusa: (caseId)         => api.post(`/collection/${caseId}/hayabusa`),
  getHayabusa: (caseId, params) => api.get(`/collection/${caseId}/hayabusa`, { params }),
  deleteData:  (caseId) => api.delete(`/collection/${caseId}/data`),
  exportCsv: (caseId, params) => api.get(`/collection/${caseId}/export/csv`, { params, responseType: 'blob' }),

  exportCsvStream: (caseId, params) => api.get(`/collection/${caseId}/export-csv-stream`, { params, responseType: 'blob' }),

  openPitSession:  (caseId, keepAlive = '5m') => api.post(`/collection/${caseId}/timeline/session`, { keep_alive: keepAlive }),
  closePitSession: (caseId, pitId)            => api.delete(`/collection/${caseId}/timeline/session`, { data: { pit_id: pitId } }),
  evidenceIds: (caseId) => api.get(`/collection/${caseId}/evidence-ids`),

  rawFields: (caseId, artifactType) => api.get(`/collection/${caseId}/timeline/raw-fields`, { params: { artifact_type: artifactType } }),

  hostTime: (caseId) => api.get(`/collection/${caseId}/host-time`),
  heatmap: (caseId, params) => api.get(`/collection/${caseId}/heatmap`, { params }),

  deadTime: (caseId, params) => api.get(`/collection/${caseId}/dead-time`, { params }),

  verdicts:       (caseId)                     => api.get(`/collection/${caseId}/verdicts`),
  setVerdict:     (caseId, data)               => api.post(`/collection/${caseId}/verdicts`, data),
  deleteVerdict:  (caseId, eventRef)           => api.delete(`/collection/${caseId}/verdicts/${encodeURIComponent(eventRef)}`),

  timelineRowRaw: (caseId, id)                 => api.get(`/collection/${caseId}/timeline-row/${id}/raw`),
  timelineMappings: (caseId)                   => api.get(`/collection/${caseId}/timeline/mappings`),
  timelineGroups: (caseId, by, params = {})    => api.get(`/collection/${caseId}/timeline/groups`, { params: { by: Array.isArray(by) ? by.join(',') : by, ...params } }),
  timelineContext: (caseId, anchorId, { n = 25, allHosts = false } = {}) =>
    api.get(`/collection/${caseId}/timeline/context`, { params: { anchor_id: anchorId, n, all_hosts: allHosts } }),
  timelineDiff: (caseId, sideA, sideB, { limit = 500 } = {}) =>
    api.get(`/collection/${caseId}/timeline/diff`, { params: {
      a_evidence: sideA.evidenceId || undefined, a_host: sideA.hostName || undefined,
      b_evidence: sideB.evidenceId || undefined, b_host: sideB.hostName || undefined, limit } }),
  updateTimelineTags: (caseId, id, tags)       => api.patch(`/collection/${caseId}/timeline/${id}/tags`, { tags }),
  bulkUpdateTimelineTags: (caseId, updates)    => api.post(`/collection/${caseId}/timeline/tags/bulk`, { updates }),
  importCsv: (caseId, formData, onUploadProgress) =>
    api.post(`/collection/${caseId}/import-csv`, formData, { headers: { 'Content-Type': 'multipart/form-data' }, onUploadProgress }),
  files: (caseId, evidenceId, chemin = '') =>
    api.get(`/collection/${caseId}/files`, { params: { evidence_id: evidenceId, path: chemin } }),
  fileContent: (caseId, evidenceId, chemin, params = {}) =>
    api.get(`/collection/${caseId}/file/content`, { params: { evidence_id: evidenceId, path: chemin, ...params } }),
  fileDownload: (caseId, evidenceId, chemin) =>
    api.get(`/collection/${caseId}/file/download`, { params: { evidence_id: evidenceId, path: chemin }, responseType: 'blob' }),
  filesSearch: (caseId, evidenceId, q, chemin = '') =>
    api.get(`/collection/${caseId}/files/search`, { params: { evidence_id: evidenceId, q, path: chemin } }),
  artifactSummary: (caseId, evidenceId) =>
    api.get(`/collection/${caseId}/artifact-summary`, { params: { evidence_id: evidenceId } }),
  fileHive: (caseId, evidenceId, chemin, { key, search } = {}) =>
    api.get(`/collection/${caseId}/file/hive`, { params: { evidence_id: evidenceId, path: chemin, ...(key ? { key } : {}), ...(search ? { search } : {}) } }),
};

export const columnPrefsAPI = {
  list:   (artifactType, caseId) => api.get('/column-prefs', { params: { artifact_type: artifactType, case_id: caseId } }),
  upsert: (artifactType, data)   => api.put(`/column-prefs/${artifactType}`, data),
  remove: (artifactType, scope, caseId) => api.delete(`/column-prefs/${artifactType}`, { params: { scope, case_id: caseId } }),
};

export const timelineRulesAPI = {
  list:    (caseId) => api.get('/timeline-rules', { params: { case_id: caseId } }),
  create:  (data)   => api.post('/timeline-rules', data),
  update:  (id, data) => api.put(`/timeline-rules/${id}`, data),
  remove:  (id)     => api.delete(`/timeline-rules/${id}`),
  reorder: (updates) => api.patch('/timeline-rules/reorder', { updates }),
};

export const searchAPI = {
  search: (q, type) => api.get('/search', { params: { q, type } }),
};

export const mitreAPI = {
  list:   (caseId)        => api.get(`/mitre/${caseId}`),
  add:    (caseId, data)  => api.post(`/mitre/${caseId}`, data),
  update: (caseId, id, data) => api.patch(`/mitre/${caseId}/${id}`, data),
  remove: (caseId, id)    => api.delete(`/mitre/${caseId}/${id}`),
};

export const artifactsAPI = {
  refsWithNotes: (caseId)                    => api.get(`/artifacts/${caseId}/refs-with-notes`),
  getNotes:      (caseId, ref)               => api.get(`/artifacts/${caseId}/${ref}/notes`),
  createNote:    (caseId, ref, note)         => api.post(`/artifacts/${caseId}/${ref}/notes`, { note }),
  updateNote:    (caseId, ref, noteId, note) => api.put(`/artifacts/${caseId}/${ref}/notes/${noteId}`, { note }),
  deleteNote:    (caseId, ref, noteId)       => api.delete(`/artifacts/${caseId}/${ref}/notes/${noteId}`),
};

export const threatHuntingAPI = {

  yaraRules:       ()              => api.get('/threat-hunting/yara/rules'),
  yaraRuleStats:   ()              => api.get('/threat-hunting/yara/rule-stats'),
  createYaraRule:  (data)          => api.post('/threat-hunting/yara/rules', data),
  updateYaraRule:  (id, data)      => api.put(`/threat-hunting/yara/rules/${id}`, data),
  deleteYaraRule:  (id)            => api.delete(`/threat-hunting/yara/rules/${id}`),

  scanEvidence:    (evidenceId)    => api.post(`/threat-hunting/yara/scan/${evidenceId}`),
  scanCase:        (caseId)        => api.post(`/threat-hunting/yara/scan-case/${caseId}`),
  yaraResultsCase: (caseId)        => api.get(`/threat-hunting/yara/results/${caseId}`),
  yaraResultsEvidence: (evidenceId) => api.get(`/threat-hunting/yara/results/evidence/${evidenceId}`),

  sigmaRules:      ()              => api.get('/threat-hunting/sigma/rules'),
  sigmaRule:       (id)            => api.get(`/threat-hunting/sigma/rules/${id}`),
  createSigmaRule: (data)          => api.post('/threat-hunting/sigma/rules', data),
  updateSigmaRule: (id, data)      => api.put(`/threat-hunting/sigma/rules/${id}`, data),
  deleteSigmaRule: (id)            => api.delete(`/threat-hunting/sigma/rules/${id}`),

  sigmaHunt:       (caseId, ruleId) => api.post(`/threat-hunting/sigma/hunt/${caseId}`, { ruleId }),
  sigmaScanCase:   (caseId)         => api.post(`/threat-hunting/sigma/scan-case/${caseId}`, {}, { timeout: 600_000 }),
  sigmaHunts:      (caseId)         => api.get(`/threat-hunting/sigma/hunts/${caseId}`),
  sigmaSetVerdict: (caseId, ruleId, status, note) =>
    api.put(`/threat-hunting/sigma/verdict/${caseId}/${ruleId}`, { status, note }),

  githubRepos:     (type)                        => api.get(`/threat-hunting/github/repos?type=${type}`),
  githubTree:      (owner, repo, branch, type)   => api.get(`/threat-hunting/github/tree?owner=${encodeURIComponent(owner)}&repo=${encodeURIComponent(repo)}&branch=${encodeURIComponent(branch)}&type=${type}`),
  githubImport:    (data)                        => api.post('/threat-hunting/github/import', data),
  githubImportZip: (data)                        => api.post('/threat-hunting/github/import-zip', data, { timeout: 600_000 }),
  sysmonImport:    (key)                         => api.post(`/threat-hunting/sysmon/configs/${key}/import`, {}, { timeout: 30_000 }),
  sysmonLibrary:   ()                            => api.get('/threat-hunting/sysmon/library'),
  sysmonLibraryContent: (key)                    => api.get(`/threat-hunting/sysmon/library/${key}/content`, { responseType: 'blob' }),
  sysmonLibraryDelete:  (key)                    => api.delete(`/threat-hunting/sysmon/library/${key}`),
  runAll:          (caseId)                      => api.post(`/threat-hunting/run-all/${caseId}`),
  runAllStatus:    (caseId)                      => api.get(`/threat-hunting/run-all/${caseId}/status`),
  runAllScope:     (caseId)                      => api.get(`/threat-hunting/run-all/${caseId}/scope`),
};

export const sysmonAPI = {
  list: () => api.get('/sysmon/configs'),
  download: (id) => api.get(`/sysmon/configs/${id}/download`, { responseType: 'blob' }),
  markDeployed: (id, notes) => api.post(`/sysmon/configs/${id}/mark-deployed`, { notes }),
};

export const bookmarksAPI = {
  list:   (caseId)           => api.get(`/cases/${caseId}/bookmarks`),
  create: (caseId, data)     => api.post(`/cases/${caseId}/bookmarks`, data),
  update: (caseId, id, data) => api.put(`/cases/${caseId}/bookmarks/${id}`, data),
  remove: (caseId, id)       => api.delete(`/cases/${caseId}/bookmarks/${id}`),
};

export const savedSearchesAPI = {
  list:   (caseId)           => api.get(`/cases/${caseId}/saved-searches`),
  create: (caseId, data)     => api.post(`/cases/${caseId}/saved-searches`, data),
  update: (caseId, id, data) => api.put(`/cases/${caseId}/saved-searches/${id}`, data),
  remove: (caseId, id)       => api.delete(`/cases/${caseId}/saved-searches/${id}`),
};

export const investigationAPI = {
  get:        (caseId)            => api.get(`/cases/${caseId}/investigation`),
  seed:       (caseId)            => api.post(`/cases/${caseId}/investigation/seed`),
  addStep:    (caseId, data)      => api.post(`/cases/${caseId}/investigation/steps`, data),
  updateStep: (caseId, id, data)  => api.put(`/cases/${caseId}/investigation/steps/${id}`, data),
  removeStep: (caseId, id)        => api.delete(`/cases/${caseId}/investigation/steps/${id}`),
  navigator:  (caseId)            => api.get(`/cases/${caseId}/investigation/navigator`),
};

export const threatIntelAPI = {
  feeds:        ()               => api.get('/threat-intel/feeds'),
  addFeed:      (data)           => api.post('/threat-intel/feeds', data),
  deleteFeed:   (id)             => api.delete(`/threat-intel/feeds/${id}`),
  fetchFeed:    (id)             => api.post(`/threat-intel/feeds/${id}/fetch`),
  indicators:   (params)         => api.get('/threat-intel/indicators', { params }),
  stats:        ()               => api.get('/threat-intel/stats'),
  correlate:    (caseId)         => api.post(`/threat-intel/correlate/${caseId}`),
  correlations: (caseId)         => api.get(`/threat-intel/correlations/${caseId}`),
};

export const mispAPI = {
  instances:      ()      => api.get('/misp/instances'),
  addInstance:    (data)  => api.post('/misp/instances', data),
  deleteInstance: (id)    => api.delete(`/misp/instances/${id}`),
  testInstance:   (id)    => api.post(`/misp/instances/${id}/test`),
  syncInstance:   (id)    => api.post(`/misp/instances/${id}/sync`),
};

export const playbooksAPI = {

  list:          ()                          => api.get('/playbooks'),
  get:           (id)                        => api.get(`/playbooks/${id}`),
  myOpenSteps:   ()                          => api.get('/playbooks/my-open-steps'),

  caseInstances: (caseId)                    => api.get(`/playbooks/cases/${caseId}`),
  instanceSteps: (caseId, instanceId)        => api.get(`/playbooks/cases/${caseId}/${instanceId}/steps`),
  start:         (caseId, playbookId)        => api.post(`/playbooks/cases/${caseId}/start`, { playbook_id: playbookId }),
  updateStep:    (caseId, instanceId, stepId, data) => api.put(`/playbooks/cases/${caseId}/${instanceId}/steps/${stepId}`, data),
};

export const dfiqAPI = {
  scenarios:      ()                       => api.get('/dfiq/scenarios'),
  scenario:       (id)                     => api.get(`/dfiq/scenarios/${id}`),
  createScenario: (data)                   => api.post('/dfiq/scenarios', data),
  updateScenario: (id, data)               => api.put(`/dfiq/scenarios/${id}`, data),
  deleteScenario: (id)                     => api.delete(`/dfiq/scenarios/${id}`),
  addQuestion:    (id, data)               => api.post(`/dfiq/scenarios/${id}/questions`, data),
  caseInstances:  (caseId)                 => api.get(`/cases/${caseId}/dfiq`),
  attach:         (caseId, scenarioId)     => api.post(`/cases/${caseId}/dfiq/attach`, { scenario_id: scenarioId }),
  detach:         (caseId, instanceId)     => api.delete(`/cases/${caseId}/dfiq/${instanceId}`),
  answers:        (caseId, instanceId)     => api.get(`/cases/${caseId}/dfiq/${instanceId}/answers`),
  setAnswer:      (caseId, instanceId, qId, data) => api.put(`/cases/${caseId}/dfiq/${instanceId}/answers/${qId}`, data),
  addEvidence:    (caseId, instanceId, qId, bookmarkId) => api.post(`/cases/${caseId}/dfiq/${instanceId}/answers/${qId}/evidence`, { bookmark_id: bookmarkId }),
  removeEvidence: (caseId, instanceId, qId, bookmarkId) => api.delete(`/cases/${caseId}/dfiq/${instanceId}/answers/${qId}/evidence/${bookmarkId}`),
};

export const legalHoldAPI = {
  enable:   (caseId, reason) => api.post(`/cases/${caseId}/legal-hold`, { reason }),
  disable:  (caseId)         => api.delete(`/cases/${caseId}/legal-hold`),
  manifest: (caseId)         => api.get(`/cases/${caseId}/legal-hold/manifest`, { responseType: 'blob' }),
};

export const pcapAPI = {
  upload: (caseId, file, onProgress) => {
    const fd = new FormData();
    fd.append('pcap', file);
    return api.post(`/collection/${caseId}/pcap`, fd, {
      headers: { 'Content-Type': 'multipart/form-data' },
      onUploadProgress: onProgress,
    });
  },
};

export const pinsAPI = {
  list:    (caseId)        => api.get(`/timeline-pins/${caseId}`),
  add:     (caseId, data)  => api.post(`/timeline-pins/${caseId}`, data),
  remove:  (caseId, pinId) => api.delete(`/timeline-pins/${caseId}/${pinId}`),
  promote: (caseId, pinId) => api.patch(`/timeline-pins/${caseId}/${pinId}/promote`),
};

export const feedbackAPI = {
  submit: (data)         => api.post('/feedback', data),
  mine:   ()             => api.get('/feedback/mine'),
  list:   (params)       => api.get('/feedback', { params }),
  update: (id, data)     => api.patch(`/feedback/${id}`, data),
};

export const aiCopilotAPI = {
  health:         ()                => api.get('/ai/health'),
  models:         ()                => api.get('/ai/models'),
  history:        (caseId)          => api.get(`/cases/${caseId}/ai/history`),
  clearHistory:   (caseId)          => api.delete(`/cases/${caseId}/ai/history`),
  chat:           (caseId, data)    => api.post(`/cases/${caseId}/ai/chat`, data),
  getContext:     (caseId)          => api.get(`/cases/${caseId}/ai/context`),
  saveContext:    (caseId, freeText) => api.put(`/cases/${caseId}/ai/context`, { freeText }),
  clearContext:   (caseId)          => api.delete(`/cases/${caseId}/ai/context`),
};

export const settingsAPI = {
  getDashboard: ()     => api.get('/settings/dashboard'),
  setDashboard: (data) => api.put('/settings/dashboard', data),
  getIntegrations: ()     => api.get('/settings/integrations'),
  setIntegrations: (data) => api.put('/settings/integrations', data),
  getSecurity:       ()     => api.get('/settings/security'),
  setSecurity:       (data) => api.put('/settings/security', data),
  getSecurityClient: ()     => api.get('/settings/security/client'),
  getReportNeutralisation: ()     => api.get('/settings/report-neutralisation'),
  setReportNeutralisation: (data) => api.put('/settings/report-neutralisation', data),
  getRetention:      ()       => api.get('/settings/retention'),
  setRetention:      (data)   => api.put('/settings/retention', data),
  previewRetention:  (days)   => api.get('/settings/retention/preview', { params: days ? { days } : {} }),
  runRetention:      ()       => api.post('/settings/retention/run'),
  setCaseExempt:     (caseId, exempt) => api.patch(`/settings/retention/exempt/${caseId}`, { exempt }),
};

export const triageAPI = {
  queue: () => api.get('/triage'),
  alerts:       (params)   => api.get('/triage/alerts', { params }),
  alertStats:   ()         => api.get('/triage/alerts/stats'),
  createAlert:  (data)     => api.post('/triage/alerts', data),
  updateAlert:  (id, data) => api.patch(`/triage/alerts/${id}`, data),
  dismissAlert: (id, data) => api.post(`/triage/alerts/${id}/dismiss`, data),
  deleteAlert:  (id)       => api.delete(`/triage/alerts/${id}`),
};
