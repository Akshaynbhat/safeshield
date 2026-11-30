// The dashboard's only route to the backend.

/** @typedef {import('./types').AnalysisResponse} AnalysisResponse */

// Use the frontend origin by default. Vite proxies API requests locally, and a
// deployed frontend can route the same paths or set VITE_API_BASE_URL.
export const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/$/, '');
const REQUEST_TIMEOUT_MS = 180_000;

export class ApiError extends Error {
  /**
   * @param {string} message
   * @param {number} [status]
   * @param {any} [detail]
   */
  constructor(message, status = 0, detail = null) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.detail = detail;
  }
}

/**
 * @param {any} payload
 * @param {string} fallback
 * @returns {string}
 */
function errorMessage(payload, fallback) {
  const detail = payload?.detail;
  if (typeof detail === 'string') return detail;
  if (detail?.message) return detail.message;
  if (Array.isArray(detail)) {
    return detail.map(item => String(item.msg || '').replace(/^Value error, /, '')).filter(Boolean).join('. ') || fallback;
  }
  return fallback;
}

/**
 * @param {string} path
 * @param {RequestInit & {timeoutMs?: number}} [requestOptions]
 * @returns {Promise<any>}
 */
async function request(path, requestOptions = {}) {
  const { timeoutMs = REQUEST_TIMEOUT_MS, ...options } = requestOptions;
  const controller = new AbortController();
  let timedOut = false;
  const timer = window.setTimeout(() => { timedOut = true; controller.abort(); }, timeoutMs);
  const outer = options.signal;
  if (outer) outer.addEventListener('abort', () => controller.abort(), { once: true });
  try {
    const response = await fetch(`${API_BASE_URL}${path}`, { credentials: 'include', ...options, signal: controller.signal });
    const payload = await response.json().catch(() => null);
    if (!response.ok) throw new ApiError(errorMessage(payload, `The API answered with an error (${response.status}).`), response.status, payload?.detail);
    return payload;
  } catch (error) {
    if (error instanceof ApiError) throw error;
    if (error instanceof DOMException && error.name === 'AbortError') {
      if (timedOut) throw new ApiError(`This took longer than ${Math.round(timeoutMs / 60_000)} minutes. The API may still be working, so check Cases before trying again.`);
      throw new ApiError('Stopped waiting. The API may still finish this and save it under Cases.', 0, { code: 'cancelled' });
    }
    throw new ApiError(`The API isn't answering at ${API_BASE_URL}. Start it and try again.`, 0, { code: 'offline' });
  } finally {
    window.clearTimeout(timer);
  }
}

const json = { 'Content-Type': 'application/json' };
const id = (/** @type {string} */ value) => encodeURIComponent(value);

export const api = {
  /** @returns {Promise<{status: string, version: string}>} */
  health() { return request('/health'); },
  /**
   * @param {{text?: string, url?: string, email?: string, html?: string, searchWeb: boolean, signal?: AbortSignal}} input
   * @returns {Promise<AnalysisResponse>}
   */
  analyze({ text, url, email, html, searchWeb, signal }) {
    return request('/api/cases/analyze', {
      method: 'POST',
      headers: json,
      body: JSON.stringify({ text: text || null, url: url || null, email: email || null, html: html || null, search_web: searchWeb }),
      signal,
    });
  },
  /** @param {string} caseId @returns {Promise<AnalysisResponse>} */
  getCase(caseId) { return request(`/api/cases/${id(caseId)}`); },
  /**
   * @param {string} [riskLevel]
   * @param {number} [limit]
   * @returns {Promise<import('./types').CaseHistory>}
   */
  getHistory(riskLevel = '', limit = 100, q = '', kind = '') {
    const params = new URLSearchParams({ limit: String(limit) });
    if (q) params.set('q', q);
    if (kind) params.set('kind', kind);
    if (riskLevel) params.set('risk_level', riskLevel);
    return request(`/api/cases?${params}`);
  },
  /** @param {string} caseId @returns {Promise<AnalysisResponse>} */
  getExport(caseId) { return request(`/api/cases/${id(caseId)}/export`); },
  /** @param {string} caseId @returns {Promise<{ deleted: boolean }>} */
  deleteCase(caseId) { return request(`/api/cases/${id(caseId)}`, { method: 'DELETE' }); },
  /** @returns {Promise<import('./types').AccountState>} */
  getAccount() { return request('/api/auth/me'); },
  /** @param {string} email @param {string} password */
  login(email, password) { return request('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email, password }) }); },
  /** @param {string} email @param {string} password */
  signup(email, password) { return request('/api/auth/signup', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email, password }) }); },
  logout() { return request('/api/auth/logout', { method: 'POST' }); },
  /** Deletes the signed-in account and its saved cases. @param {string} password */
  deleteAccount(password) { return request('/api/auth/account', { method: 'DELETE', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password }) }); },
  /** @param {string} caseId @returns {Promise<any>} */
  getReport(caseId) { return request(`/api/cases/${id(caseId)}/report`); },
  /** @returns {Promise<import('./types').Overview>} */
  getOverview() { return request('/api/overview'); },
  /** @param {string} caseId */
  reportPdfUrl(caseId) { return `${API_BASE_URL}/api/cases/${id(caseId)}/report.pdf`; },
  /** @param {string} caseId @returns {Promise<import('./types').Explanation>} */
  getExplanation(caseId) { return request(`/api/cases/${id(caseId)}/explanation`); },
  /** @returns {Promise<{scenarios: import('./types').Scenario[]}>} */
  getReplayScenarios() { return request('/api/replay/scenarios'); },
  /** @param {string} scenarioId @returns {Promise<AnalysisResponse>} */
  startReplay(scenarioId) { return request(`/api/replay/${id(scenarioId)}/start`, { method: 'POST' }); },

  // Reviewer routes. The server refuses them to anyone without the admin role.
  /** @param {string[]} statuses @param {string} [riskLevel] @returns {Promise<{cases: import('./types').QueueItem[], total: number}>} */
  getReviewQueue(statuses, riskLevel = '') {
    const params = new URLSearchParams({ limit: '100' });
    statuses.forEach(status => params.append('status', status));
    if (riskLevel) params.set('risk_level', riskLevel);
    return request(`/api/admin/reviews?${params}`);
  },
  /** @param {string} caseId @returns {Promise<import('./types').ReviewCase>} */
  getReviewCase(caseId) { return request(`/api/admin/cases/${id(caseId)}`); },
  /** @param {string} caseId @param {Record<string, unknown>} decision */
  decide(caseId, decision) { return request(`/api/admin/cases/${id(caseId)}/review`, { method: 'POST', headers: json, body: JSON.stringify(decision) }); },
  /** @param {string} [state] @returns {Promise<{records: import('./types').FeedbackRecord[], total: number}>} */
  getFeedback(state = '') { return request(`/api/admin/feedback?limit=100${state ? `&state=${state}` : ''}`); },
  /** @param {string} recordId @param {string} state @param {string} reason */
  setFeedbackState(recordId, state, reason) { return request(`/api/admin/feedback/${id(recordId)}/state`, { method: 'POST', headers: json, body: JSON.stringify({ state, reason }) }); },
  /** @returns {Promise<Record<string, unknown>>} */
  getMonitoring() { return request('/api/admin/monitoring'); },

  // My Results and feedback. The server returns only the signed-in user's own records.
  /** @param {Record<string, string | number>} params @returns {Promise<import('./types').ResultsPage>} */
  myResults(params) { return request(`/api/me/results?${query(params)}`); },
  /** Every result the filters match, as a CSV file (opened as a download, like the PDF report). @param {Record<string, string | number>} params */
  myResultsCsvUrl(params) { return `${API_BASE_URL}/api/me/results.csv?${query(params)}`; },
  /** @returns {Promise<import('./types').Analytics>} */
  myAnalytics() { return request('/api/me/analytics'); },
  /** @param {string} caseId @returns {Promise<{feedback: import('./types').MyFeedback | null}>} */
  getMyFeedback(caseId) { return request(`/api/cases/${id(caseId)}/feedback`); },
  /** @param {string} caseId @param {Record<string, unknown>} body @returns {Promise<{feedback: import('./types').MyFeedback}>} */
  giveFeedback(caseId, body) { return request(`/api/cases/${id(caseId)}/feedback`, { method: 'POST', headers: json, body: JSON.stringify(body) }); },
  /** @param {string} caseId @param {string} body @returns {Promise<{feedback: import('./types').MyFeedback}>} */
  addFeedbackInfo(caseId, body) { return request(`/api/cases/${id(caseId)}/feedback/messages`, { method: 'POST', headers: json, body: JSON.stringify({ body }) }); },

  // Administrator dashboard. Every route checks the role on the server.
  /** @param {Record<string, string | number>} params @returns {Promise<import('./types').ResultsPage>} */
  adminResults(params) { return request(`/api/admin/results?${query(params)}`); },
  /** @returns {Promise<import('./types').AdminAnalytics>} */
  adminAnalytics() { return request('/api/admin/analytics'); },
  /** @param {string[]} statuses @param {string} [verdict] @returns {Promise<{items: import('./types').AdminFeedback[], total: number}>} */
  feedbackQueue(statuses, verdict = '') {
    const params = new URLSearchParams({ limit: '100' });
    statuses.forEach(status => params.append('status', status));
    if (verdict) params.set('verdict', verdict);
    return request(`/api/admin/user-feedback?${params}`);
  },
  /** @param {string} feedbackId */
  startFeedbackReview(feedbackId) { return request(`/api/admin/user-feedback/${id(feedbackId)}/start`, { method: 'POST' }); },
  /** @param {string} feedbackId @param {Record<string, unknown>} body */
  decideFeedback(feedbackId, body) { return request(`/api/admin/user-feedback/${id(feedbackId)}/decision`, { method: 'POST', headers: json, body: JSON.stringify(body) }); },
  /** @param {string} feedbackId @param {string} decision @param {string} reason */
  decideTraining(feedbackId, decision, reason) { return request(`/api/admin/user-feedback/${id(feedbackId)}/training`, { method: 'POST', headers: json, body: JSON.stringify({ decision, reason }) }); },
  /** @returns {Promise<{entries: import('./types').AuditEntry[], chain: {intact: boolean, broken_at: number | null, entries: number}}>} */
  auditLog() { return request('/api/admin/audit?limit=100'); },
  /** @returns {Promise<import('./types').EvaluationPage>} */
  evaluation() { return request('/api/admin/evaluation'); },
  /** Starts a run in the background. @param {boolean} useAi @returns {Promise<import('./types').EvaluationPage['job']>} */
  runEvaluation(useAi) { return request(`/api/admin/evaluation/run?use_ai=${useAi ? 'true' : 'false'}`, { method: 'POST' }); },
  /** Headline figures of the latest evaluation, for every user. @returns {Promise<{summary: import('./types').EvaluationSummary | null}>} */
  evaluationSummary() { return request('/api/evaluation/summary'); },
};

/** @param {Record<string, string | number | undefined | null>} params */
function query(params) {
  const out = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => { if (value !== '' && value != null) out.set(key, String(value)); });
  return out.toString();
}

/**
 * @param {string | null | undefined} value
 * @returns {string | null}
 */
export function safeHttpUrl(value) {
  if (!value) return null;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' || url.protocol === 'http:' ? url.href : null;
  } catch { return null; }
}
