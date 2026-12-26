/**
 * Centralized API service for SHADOW frontend.
 * Handles FastAPI validation arrays, nested error objects, plain-text errors,
 * and network failures cleanly — never exposing [object Object], undefined, or null.
 */

const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL || 'http://127.0.0.1:8000';

let authToken = null;

export function setAuthToken(token) {
  authToken = token;
}

export function clearAuthToken() {
  authToken = null;
}

export function getAuthToken() {
  return authToken;
}

function buildUrl(path) {
  return `${API_BASE_URL}${path}`;
}

function getHeaders(includeAuth = true) {
  const headers = {
    'Content-Type': 'application/json',
    Accept: 'application/json',
  };
  if (includeAuth && authToken) {
    headers['Authorization'] = `Bearer ${authToken}`;
  }
  return headers;
}

/**
 * Extract a human-readable error message from any backend/network error payload.
 */
export function extractErrorMessage(body, status) {
  if (typeof body === 'string') {
    const trimmed = body.trim();
    if (trimmed && trimmed !== '[object Object]' && !trimmed.startsWith('<!')) {
      return trimmed.slice(0, 280);
    }
  } else if (body && typeof body === 'object') {
    if (Array.isArray(body.detail) && body.detail.length > 0) {
      const first = body.detail[0];
      if (typeof first === 'string') return first;
      if (first && typeof first === 'object') {
        const loc = Array.isArray(first.loc)
          ? first.loc.filter((x) => x !== 'body').join('.')
          : '';
        const msg = first.msg || 'Invalid input.';
        return loc ? `${loc}: ${msg}` : msg;
      }
    }
    if (typeof body.detail === 'string' && body.detail.trim()) {
      return friendlyStatusMessage(body.detail.trim(), status);
    }
    if (typeof body.message === 'string' && body.message.trim()) {
      return friendlyStatusMessage(body.message.trim(), status);
    }
    if (typeof body.error === 'string' && body.error.trim()) {
      return friendlyStatusMessage(body.error.trim(), status);
    }
    if (body.error && typeof body.error === 'object' && typeof body.error.message === 'string') {
      return friendlyStatusMessage(body.error.message.trim(), status);
    }
  }

  return friendlyStatusMessage('', status);
}

function friendlyStatusMessage(raw, status) {
  const lower = (raw || '').toLowerCase();
  if (lower.includes('invalid email or password')) {
    return 'Incorrect email or password.';
  }
  if (lower.includes('email already registered')) {
    return 'This email is already registered.';
  }
  if (lower.includes('username already taken')) {
    return 'This username is already taken.';
  }
  if (lower.includes('inactive')) {
    return 'Your account is currently disabled. Please contact an administrator.';
  }
  if (lower.includes('token') && lower.includes('expired')) {
    return 'Your session has expired. Please sign in again.';
  }
  if (raw) return raw;
  if (status === 401) return 'Authentication required. Please sign in.';
  if (status === 403) return 'You do not have permission to perform this action.';
  if (status === 404) return 'The requested resource was not found.';
  if (status === 422) return 'Please check your input and try again.';
  if (status === 429) return 'Too many requests. Please wait a moment and try again.';
  if (status === 503) return 'The service is temporarily unavailable.';
  if (status >= 500) return 'An unexpected server error occurred. Please try again.';
  return 'Request could not be completed. Please try again.';
}

let refreshing = null;
let generation = 0;
let requests = new AbortController();
const sessionEvents = typeof BroadcastChannel === 'function'
  ? new BroadcastChannel('shadow-session-events') : null;
sessionEvents?.addEventListener('message', ({ data }) => {
  if (data === 'signed-out') endSession();
});

function sessionRequest(path, data) {
  return post(path, data, {
    includeAuth: false,
    credentials: 'include',
    headers: { ...getHeaders(false), 'X-Shadow-CSRF': '1' },
    signal: AbortSignal.timeout(15000),
  });
}

// Serialize cookie rotations across same-origin tabs and coalesce callers in this tab.
function serialized(action) {
  return navigator.locks ? navigator.locks.request('shadow-session', action) : action();
}

function retireRequests() {
  generation++;
  const previous = requests;
  requests = new AbortController();
  clearAuthToken();
  previous.abort();
}

function endSession() {
  retireRequests();
  window.dispatchEvent(new Event('shadow:signed-out'));
}

function accessClaims(token) {
  const part = token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
  return JSON.parse(atob(part));
}

export function refreshSession() {
  if (!refreshing) {
    const epoch = generation;
    refreshing = serialized(async () => {
      if (epoch !== generation) return null;
      try {
        const result = await sessionRequest('/auth/refresh');
        if (epoch !== generation) return null;
        if (!result?.access_token) {
          endSession();
          return null;
        }
        // A different account may have signed in from another tab.
        // Never replay an action under a different session.
        if (authToken && accessClaims(authToken).sid !== accessClaims(result.access_token).sid) {
          endSession();
          return null;
        }
        setAuthToken(result.access_token);
        return authToken;
      } catch (err) {
        if (epoch === generation && [401, 403].includes(err.status)) endSession();
        throw err;
      }
    }).finally(() => { refreshing = null; });
  }
  return refreshing;
}

export async function sessionToken() {
  if (!authToken) return null;
  if (accessClaims(authToken).exp * 1000 <= Date.now() + 10000) return refreshSession();
  return authToken;
}

export async function safeFetch(url, options) {
  const sent = options.headers?.Authorization;
  const epoch = generation;
  if (sent) {
    const session = requests.signal;
    options = {
      ...options,
      cache: 'no-store',
      signal: options.signal ? AbortSignal.any([session, options.signal]) : session,
    };
  }
  const response = await send(url, options);
  if (sent) options.signal.throwIfAborted();
  if (!sent || epoch !== generation) return response;
  if (response.status === 403) {
    const detail = await response.clone().json().catch(() => ({}));
    if (epoch === generation && detail.detail === 'Account is disabled') endSession();
  }
  if (response.status !== 401) return response;
  const next = sent === 'Bearer ' + authToken ? await refreshSession() : authToken;
  if (!next || epoch !== generation) return response;
  const retry = await send(url, {
    ...options, headers: { ...options.headers, Authorization: 'Bearer ' + next },
  });
  if (retry.status === 401 && epoch === generation) endSession();
  return retry;
}

async function send(url, options) {
  try {
    return await fetch(url, options);
  } catch (cause) {
    if (options.signal?.aborted) throw cause;
    const err = new Error('The server is currently unavailable. Verify the backend is running on http://127.0.0.1:8000.');
    err.status = 0;
    err.isNetworkError = true;
    throw err;
  }
}

async function handleResponse(response) {
  if (response.status === 204) return null;
  const contentType = response.headers.get('content-type') || '';
  let body = null;
  try {
    if (contentType.includes('application/json')) {
      body = await response.json();
    } else {
      body = await response.text();
    }
  } catch (err) {
    if (err.name === 'AbortError') throw err;
    body = null;
  }

  if (!response.ok) {
    const message = extractErrorMessage(body, response.status);
    const error = new Error(message);
    error.status = response.status;
    error.body = body;
    throw error;
  }
  return body;
}

export async function get(path, options = {}) {
  let url = buildUrl(path);
  if (options.params) {
    const searchParams = new URLSearchParams();
    for (const [key, value] of Object.entries(options.params)) {
      if (value !== undefined && value !== null && value !== '') {
        searchParams.append(key, value);
      }
    }
    const qs = searchParams.toString();
    if (qs) url += `?${qs}`;
  }
  const { params: _p, includeAuth, ...rest } = options;
  const response = await safeFetch(url, {
    method: 'GET',
    headers: getHeaders(includeAuth !== false),
    ...rest,
  });
  return handleResponse(response);
}

export async function post(path, data, options = {}) {
  const { params, includeAuth, ...rest } = options;
  let url = buildUrl(path);
  if (params) {
    const searchParams = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== null && v !== '') searchParams.append(k, v);
    }
    const qs = searchParams.toString();
    if (qs) url += `?${qs}`;
  }
  const response = await safeFetch(url, {
    method: 'POST',
    headers: getHeaders(includeAuth !== false),
    body: data === null || data === undefined ? undefined : JSON.stringify(data),
    ...rest,
  });
  return handleResponse(response);
}

export async function put(path, data, options = {}) {
  const { includeAuth, ...rest } = options;
  const response = await safeFetch(buildUrl(path), {
    method: 'PUT',
    headers: getHeaders(includeAuth !== false),
    body: JSON.stringify(data),
    ...rest,
  });
  return handleResponse(response);
}

export async function patch(path, data, options = {}) {
  const { includeAuth, ...rest } = options;
  const response = await safeFetch(buildUrl(path), {
    method: 'PATCH',
    headers: getHeaders(includeAuth !== false),
    body: JSON.stringify(data),
    ...rest,
  });
  return handleResponse(response);
}

export async function del(path, options = {}) {
  const { includeAuth, ...rest } = options;
  const response = await safeFetch(buildUrl(path), {
    method: 'DELETE',
    headers: getHeaders(includeAuth !== false),
    ...rest,
  });
  return handleResponse(response);
}

export const authApi = {
  register: (userData) => post('/auth/register', userData, { includeAuth: false }),
  login: (credentials) => serialized(async () => {
    const start = generation;
    const result = await sessionRequest('/auth/login', credentials);
    if (start !== generation) throw new DOMException('Session ended', 'AbortError');
    retireRequests();
    // Another tab must not keep rendering the old account under a new cookie.
    sessionEvents?.postMessage('signed-out');
    return result;
  }),
  logout: () => {
    // Retire local requests immediately. Serialize revocation behind any cookie rotation.
    endSession();
    sessionEvents?.postMessage('signed-out');
    return serialized(() => sessionRequest('/auth/logout'));
  },
  me: () => get('/auth/me'),
  roles: () => get('/auth/roles', { includeAuth: false }),
  forgotPassword: (email) =>
    post('/auth/forgot-password', { email }, { includeAuth: false }),
  resetPassword: (token, new_password, confirm_password) =>
    post(
      '/auth/reset-password',
      { token, new_password, confirm_password },
      { includeAuth: false }
    ),
};

export const targetApi = {
  list: () => get('/targets'),
  create: (targetData) => post('/targets', targetData),
  remove: (targetId) => del(`/targets/${targetId}`),
};

export const assessmentApi = {
  list: () => get('/assessments'),
  create: (targetId) => post('/assessments', { target_id: targetId }),
  get: (assessmentId) => get(`/assessments/${assessmentId}`),
  cancel: (assessmentId) => post(`/assessments/${assessmentId}/cancel`),
  findings: (assessmentId, severity) =>
    get(`/assessments/${assessmentId}/findings`, {
      params: severity ? { severity } : undefined,
    }),
};

export const healthApi = {
  check: () => get('/health', { includeAuth: false }),
  database: () => get('/health/database', { includeAuth: false }),
};

export const reconApi = {
  scan: (target) => post('/recon/scan', null, { params: { target } }),
  list: () => get('/recon'),
  get: (resultId) => get(`/recon/${resultId}`),
  dns: (resultId) => get(`/recon/${resultId}/dns`),
  ssl: (resultId) => get(`/recon/${resultId}/ssl`),
  technologies: (resultId) => get(`/recon/${resultId}/technologies`),
  assets: () => get('/recon/assets'),
  assetsByType: (assetType) => get(`/recon/assets/${assetType}`),
  assetGraph: () => get('/recon/assets/graph'),
};

export const vulnApi = {
  scan: (target, modules) =>
    post('/vulnerabilities/scan', null, { params: { target, modules } }),
  list: () => get('/vulnerabilities'),
  summary: () => get('/vulnerabilities/summary'),
  get: (vulnId) => get(`/vulnerabilities/${vulnId}`),
  updateStatus: (vulnId, status, notes) =>
    patch(`/vulnerabilities/${vulnId}/status`, { status, notes }),
};

export const nativeApi = {
  status: () => get('/native/status', { includeAuth: false }),
  analyze: (payload) => post('/native/analyze', payload),
  analyzeHar: (har, maxEntries = 50) =>
    post('/native/analyze/har', { har, max_entries: maxEntries }),
};

export const projectReviewApi = {
  upload: async (file, onProgress, abortRef) => {
    const formData = new FormData();
    formData.append('file', file);
    let cancelled = false;
    if (abortRef) abortRef.current = { abort: () => { cancelled = true; } };
    const session = requests.signal;
    const token = await sessionToken();
    session.throwIfAborted();
    if (cancelled) throw new DOMException('Upload cancelled.', 'AbortError');
    if (!token) throw new Error("Sign in to upload a file.");
    const headers = {};
    if (token) headers['Authorization'] = `Bearer ${token}`;
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      const abort = () => xhr.abort();
      session.addEventListener('abort', abort, { once: true });
      xhr.addEventListener('loadend', () => session.removeEventListener('abort', abort));
      if (abortRef) { abortRef.current = { abort: () => xhr.abort() }; }
      xhr.open('POST', buildUrl('/project-review/upload'));
      Object.keys(headers).forEach((k) => xhr.setRequestHeader(k, headers[k]));
      if (onProgress) {
        xhr.upload.addEventListener('progress', (e) => {
          if (e.lengthComputable) onProgress(Math.round((e.loaded / e.total) * 100));
        });
      }
      xhr.onload = () => {
        let body = null;
        try { body = JSON.parse(xhr.responseText); } catch { body = xhr.responseText; }
        if (xhr.status >= 200 && xhr.status < 300) resolve(body);
        else {
          const err = new Error(extractErrorMessage(body, xhr.status));
          err.status = xhr.status;
          err.body = body;
          reject(err);
        }
      };
      xhr.onerror = () => reject(new Error('The server is currently unavailable. Verify the backend is running on http://127.0.0.1:8000.'));
      xhr.onabort = () => reject(new DOMException('Upload cancelled.', 'AbortError'));
      xhr.send(formData);
    });
  },  get: (reviewId) => get(`/project-review/${reviewId}`),
  list: (limit = 50) => get('/project-review/', { params: { limit } }),
  configReview: (reviewId) =>
    post(`/project-review/${reviewId}/config-review`),
  generateReport: (reviewId, payload) =>
    post(`/project-review/${reviewId}/report`, payload),
  analytics: () => get('/project-review/analytics/summary'),
};

export const aiApi = {
  connection: () => get('/ai/connection'),
  chat: (message, conversationId, target, includeFindings, includeTargetContext) =>
    post('/ai/chat', {
      message,
      conversation_id: conversationId,
      target,
      include_findings: includeFindings,
      include_target_context: includeTargetContext,
    }),
  conversations: () => get('/ai/conversations'),
  createConversation: (title, target) =>
    post('/ai/conversations', null, { params: { title, target } }),
  getConversation: (conversationId) => get(`/ai/conversations/${conversationId}`),
  deleteConversation: (conversationId) => del(`/ai/conversations/${conversationId}`),
  suggestedQuestions: () => get('/ai/suggested-questions'),
  tokenUsage: () => get('/ai/token-usage'),
};

export const reportApi = {
  generate: (reportData) => post('/reports/generate', reportData),
  list: () => get('/reports'),
  get: (reportId, options) => get(`/reports/${reportId}`, options),
  download: async (reportId, filename) => {
    const response = await safeFetch(buildUrl('/reports/' + reportId + '/download'), {
      headers: getHeaders(),
    });
    if (!response.ok) return handleResponse(response);
    const url = URL.createObjectURL(await response.blob());
    try {
      const link = document.createElement('a');
      link.href = url;
      link.download = filename || 'shadow-report-' + reportId;
      link.click();
    } finally {
      URL.revokeObjectURL(url);
    }
  },
  remove: (reportId) => del(`/reports/${reportId}`),
};

export const analyticsApi = {
  summary: (days) =>
    get('/reports/analytics/summary', { params: days ? { days } : undefined }),
  severityDistribution: (days) =>
    get('/reports/analytics/severity-distribution', {
      params: days ? { days } : undefined,
    }),
  trends: (period, days) =>
    get('/reports/analytics/trends', { params: { period, days } }),
  comparison: (target, days) =>
    get('/reports/analytics/comparison', { params: { target, days } }),
  remediationProgress: (days) =>
    get('/reports/analytics/remediation-progress', {
      params: days ? { days } : undefined,
    }),
};

/**
 * Administration API methods (admin role only).
 */
export const adminApi = {
  dashboard: () => get('/admin/dashboard'),
  users: (params) => get('/admin/users', { params }),
  user: (userId) => get(`/admin/users/${userId}`),
  updateUser: (userId, data) => patch(`/admin/users/${userId}`, data),
  updateRole: (userId, role) => patch(`/admin/users/${userId}/role`, { role }),
  updateStatus: (userId, is_active, reason = '') =>
    patch(`/admin/users/${userId}/status`, { is_active, reason }),
  statistics: () => get('/admin/statistics'),
  systemHealth: () => get('/admin/system-health'),
  auditLogs: (params) => get('/admin/audit-logs', { params }),
  settings: () => get('/admin/settings'),
  updateSettings: (data) => patch('/admin/settings', data),
  announce: (payload) => post('/admin/notifications/announce', payload),
};

/**
 * Notification Center API methods.
 */
export const notificationApi = {
  list: (params) => get('/notifications', { params }),
  unreadCount: () => get('/notifications/unread-count'),
  markRead: (id) => patch(`/notifications/${id}/read`, {}),
  markAllRead: () => patch('/notifications/read-all', {}),
  remove: (id) => del(`/notifications/${id}`),
  preferences: () => get('/notifications/preferences'),
  updatePreferences: (data) => patch('/notifications/preferences', data),
};
