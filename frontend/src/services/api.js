import axios from 'axios';

const normalizeApiBaseUrl = (raw) => {
  const trimmed = (raw || '').trim().replace(/\/+$/, '');
  if (!trimmed) return 'http://localhost:8080/api';
  return trimmed.endsWith('/api') ? trimmed : `${trimmed}/api`;
};

export const API_BASE_URL = normalizeApiBaseUrl(import.meta.env.VITE_API_BASE_URL);

const api = axios.create({
  baseURL: API_BASE_URL,
  timeout: 20000,
  headers: {
    'Content-Type': 'application/json',
  },
});

api.interceptors.request.use((config) => {
  const token = localStorage.getItem('agentshield_token');
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      const path = window.location.pathname;
      if (path !== '/login' && path !== '/register') {
        localStorage.removeItem('agentshield_token');
        localStorage.removeItem('agentshield_user');
        window.dispatchEvent(new CustomEvent('agentshield:unauthorized'));
      }
    }
    if (error.response?.status === 403) {
      const code = error.response?.data?.details?.code;
      if (code === 'STEP_UP_REQUIRED' || code === 'FRESH_AUTH_REQUIRED') {
        window.dispatchEvent(new CustomEvent('agentshield:step-up', {
          detail: { code, message: error.response?.data?.message || 'Additional verification required.' },
        }));
      }
    }
    return Promise.reject(error);
  }
);

export const extractErrorMessage = (err) => {
  if (!err?.response) {
    return 'Unable to reach the AgentShield backend server. Please verify the API is running.';
  }
  const data = err.response.data;
  if (data?.details && typeof data.details === 'object') {
    return Object.values(data.details).join(' · ');
  }
  return data?.message || data?.error || 'Request failed. Please try again.';
};

export const authApi = {
  register: (payload) => api.post('/auth/register', payload),
  login: (payload) => api.post('/auth/login', payload),
  logout: () => api.post('/auth/logout'),
  me: () => api.get('/auth/me'),
  issueChallenge: () => api.post('/auth/step-up/challenge'),
  verifyStepUp: (payload) => api.post('/auth/step-up/verify', payload),
  freshAuth: (payload) => api.post('/auth/fresh-auth', payload),
};

export const mfaApi = {
  enroll: () => api.post('/auth/mfa/enroll'),
  confirm: (totpCode) => api.post('/auth/mfa/confirm', { totpCode }),
  disable: (payload) => api.post('/auth/mfa/disable', payload),
};

export const sessionsApi = {
  mySessions: () => api.get('/sessions/me'),
  revoke: (sessionId) => api.delete(`/sessions/${sessionId}`),
  revokeAllMine: () => api.delete('/sessions/me/all'),
  adminListAll: () => api.get('/admin/sessions'),
  adminRevokeUserAll: (userId, reason) => api.post(`/admin/users/${userId}/revoke-sessions`, { reason }),
  adminEvents: () => api.get('/admin/session-events'),
};

export const usersApi = {
  list: () => api.get('/users'),
  updateRole: (id, role) => api.patch(`/users/${id}/role`, { role }),
  getPreferences: () => api.get('/users/preferences'),
  updatePreferences: (prefs) => api.put('/users/preferences', prefs),
};

export const agentsApi = {
  list: () => api.get('/agents'),
  get: (id) => api.get(`/agents/${id}`),
  create: (payload) => api.post('/agents', payload),
  update: (id, payload) => api.put(`/agents/${id}`, payload),
  remove: (id) => api.delete(`/agents/${id}`),
  updateStatus: (id, status) => api.patch(`/agents/${id}/status`, { status }),
  getPermissions: (id) => api.get(`/agents/${id}/permissions`),
  updatePermissions: (id, permissions) => api.put(`/agents/${id}/permissions`, { permissions }),
  getInteractions: (id) => api.get(`/agents/${id}/interactions`),
};

export const permissionsApi = {
  catalog: () => api.get('/permissions'),
  policies: () => api.get('/permissions/policies'),
};

export const securityApi = {
  analyze: (payload) => api.post('/security/analyze', payload),
  simulate: (payload) => api.post('/security/simulate', payload),
  seedDemo: () => api.post('/security/seed-demo'),
};

export const interactionsApi = {
  list: (params) => api.get('/interactions', { params }),
  get: (id) => api.get(`/interactions/${id}`),
  approve: (id, note) => api.post(`/interactions/${id}/approve`, { note }),
  reject: (id, note) => api.post(`/interactions/${id}/reject`, { note }),
};

export const dashboardApi = {
  stats: () => api.get('/dashboard/stats'),
  riskDistribution: () => api.get('/dashboard/risk-distribution'),
  threatDistribution: () => api.get('/dashboard/threat-distribution'),
  agentActivity: () => api.get('/dashboard/agent-activity'),
  timeline: () => api.get('/dashboard/timeline'),
  toolActivity: () => api.get('/dashboard/tool-activity'),
  activity: () => api.get('/dashboard/activity'),
};

export const gatewayApi = {
  status: () => api.get('/gateway/status'),
  tools: () => api.get('/gateway/tools'),
  execute: (payload) => api.post('/gateway/execute', payload),
  evaluateTool: (payload) => api.post('/gateway/evaluate-tool', payload),
  sessions: () => api.get('/gateway/sessions'),
  sessionDetails: (id) => api.get(`/gateway/sessions/${id}`),
  toolCalls: () => api.get('/gateway/tool-calls'),
  executionResults: () => api.get('/gateway/execution-results'),
  runTestSuite: () => api.post('/gateway/test-suite'),
};

export const approvalsApi = {
  list: (status) => api.get('/approvals', { params: status ? { status } : {} }),
  get: (id) => api.get(`/approvals/${id}`),
  approve: (id, note) => api.post(`/approvals/${id}/approve`, { note }),
  reject: (id, note) => api.post(`/approvals/${id}/reject`, { note }),
};

export const documentsApi = {
  list: (params) => api.get('/documents', { params }),
  get: (id) => api.get(`/documents/${id}`),
  upload: (formData) => api.post('/documents/upload', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
  }),
  updatePermissions: (id, payload) => api.put(`/documents/${id}/permissions`, payload),
  remove: (id) => api.delete(`/documents/${id}`),
};

export const investigationApi = {
  traces: (params) => api.get('/investigation/traces', { params }),
  timeline: (traceId) => api.get(`/investigation/traces/${traceId}`),
  incidents: () => api.get('/investigation/incidents'),
  resolveIncident: (id) => api.put(`/investigation/incidents/${id}/resolve`),
  auditLogs: () => api.get('/investigation/audit-logs'),
  verifyAuditChain: () => api.get('/investigation/audit-logs/verify'),
};

export const behaviourApi = {
  events: () => api.get('/behaviour/events'),
  baselines: () => api.get('/behaviour/baselines'),
  acknowledge: (id) => api.put(`/behaviour/events/${id}/acknowledge`),
};

export const eventsApi = {
  issueTicket: () => api.post('/events/ticket'),
  streamUrl: (ticket) => `${API_BASE_URL}/events/stream?ticket=${encodeURIComponent(ticket)}`,
};

export const alertsApi = {
  list: (params) => api.get('/alerts', { params }),
  get: (id) => api.get(`/alerts/${id}`),
  acknowledge: (id) => api.put(`/alerts/${id}/acknowledge`),
  resolve: (id) => api.put(`/alerts/${id}/resolve`),
};

export const reportsApi = {
  list: () => api.get('/reports'),
  generate: (payload) => api.post('/reports/generate', payload),
  get: (id) => api.get(`/reports/${id}`),
  exportCsv: (id) => api.get(`/reports/${id}/export/csv`, { responseType: 'blob' }),
};

export const testingApi = {
  scenarios: () => api.get('/testing/scenarios'),
  execute: (id) => api.post(`/testing/scenarios/${id}/execute`),
  runAll: () => api.post('/testing/run-all'),
  history: () => api.get('/testing/results'),
};

export const healthApi = {
  check: () => api.get('/health'),
};

export default api;
