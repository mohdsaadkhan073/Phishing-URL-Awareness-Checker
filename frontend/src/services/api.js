/**
 * Backend API client for ThreatScan.
 *
 * Security & Privacy Rules:
 * - Requires an explicitly configured VITE_API_BASE_URL (no hardcoded fallback URL).
 * - Never logs submitted URLs or sensitive parameters to the browser console.
 * - Never visits, previews, or modifies submitted URLs.
 * - Never fabricates responses or fills missing required fields when the backend fails.
 */

const VALID_RISK_LEVELS = new Set(['Low', 'Moderate', 'High', 'Very High']);
const VALID_ML_STATUSES = new Set(['available', 'unavailable']);
const VALID_REPUTATION_STATUSES = new Set([
  'not_requested',
  'not_configured',
  'skipped_sensitive_url',
  'found',
  'not_found',
  'rate_limited',
  'timeout',
  'unavailable',
  'error',
  'not_checked',
]);

export class ApiClientError extends Error {
  constructor(message, { status = null, code = 'API_ERROR' } = {}) {
    super(message);
    this.name = 'ApiClientError';
    this.status = status;
    this.code = code;
  }
}

export function getApiBaseUrl() {
  const configured = import.meta.env.VITE_API_BASE_URL;
  if (typeof configured !== 'string' || !configured.trim()) {
    throw new ApiClientError(
      'Frontend API base URL is not configured. Set VITE_API_BASE_URL in frontend/.env (copied from frontend/.env.example) and restart Vite.',
      { code: 'CONFIG_ERROR' }
    );
  }

  const trimmed = configured.trim();
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new ApiClientError(
      'Configured VITE_API_BASE_URL is invalid. Expected a full http:// or https:// base URL.',
      { code: 'CONFIG_ERROR' }
    );
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new ApiClientError(
      'Configured VITE_API_BASE_URL must use http:// or https://.',
      { code: 'CONFIG_ERROR' }
    );
  }

  return trimmed.replace(/\/+$/, '');
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function isFiniteNonNegInt(value) {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0;
}

export function validateAnalyzeResponseShape(data) {
  if (!isPlainObject(data)) {
    return false;
  }

  if (
    typeof data.url !== 'string' ||
    data.analysis_status !== 'completed' ||
    !isFiniteNonNegInt(data.total_findings) ||
    typeof data.disclaimer !== 'string'
  ) {
    return false;
  }

  const parsed = data.parsed_url;
  if (
    !isPlainObject(parsed) ||
    typeof parsed.original_url !== 'string' ||
    typeof parsed.normalized_url !== 'string' ||
    typeof parsed.scheme !== 'string' ||
    typeof parsed.hostname !== 'string' ||
    typeof parsed.path !== 'string' ||
    !Array.isArray(parsed.query_parameter_names) ||
    !isFiniteNonNegInt(parsed.url_length) ||
    typeof parsed.is_ip_address !== 'boolean' ||
    typeof parsed.has_credentials !== 'boolean'
  ) {
    return false;
  }

  if (
    !Array.isArray(data.findings) ||
    !data.findings.every(
      (item) =>
        isPlainObject(item) &&
        typeof item.rule_id === 'string' &&
        typeof item.title === 'string' &&
        typeof item.category === 'string' &&
        typeof item.severity === 'string' &&
        typeof item.description === 'string' &&
        typeof item.recommendation === 'string'
    )
  ) {
    return false;
  }

  if (
    !Array.isArray(data.explanations) ||
    !data.explanations.every(
      (item) =>
        isPlainObject(item) &&
        typeof item.rule_id === 'string' &&
        typeof item.title === 'string' &&
        typeof item.importance === 'string' &&
        typeof item.what_was_detected === 'string' &&
        typeof item.why_suspicious === 'string' &&
        typeof item.what_to_be_careful_about === 'string' &&
        typeof item.score_contribution === 'number'
    )
  ) {
    return false;
  }

  if (
    !Array.isArray(data.recommendations) ||
    !data.recommendations.every((rec) => typeof rec === 'string')
  ) {
    return false;
  }

  const risk = data.risk_assessment;
  if (
    !isPlainObject(risk) ||
    typeof risk.score !== 'number' ||
    typeof risk.max_score !== 'number' ||
    risk.max_score <= 0 ||
    !VALID_RISK_LEVELS.has(risk.risk_level) ||
    typeof risk.category_label !== 'string' ||
    typeof risk.summary !== 'string' ||
    typeof risk.deterministic_score !== 'number' ||
    typeof risk.ml_score_contribution !== 'number' ||
    typeof risk.ml_signal_status !== 'string' ||
    typeof risk.uncertainty_note !== 'string' ||
    !isPlainObject(risk.scoring_basis) ||
    !Array.isArray(risk.scoring_basis.groups) ||
    typeof risk.scoring_basis.ml_band !== 'string' ||
    typeof risk.scoring_basis.explanation !== 'string'
  ) {
    return false;
  }

  const ml = data.ml_assessment;
  if (
    !isPlainObject(ml) ||
    !VALID_ML_STATUSES.has(ml.status) ||
    typeof ml.message !== 'string'
  ) {
    return false;
  }
  if (
    ml.status === 'available' &&
    ((ml.prediction !== 'benign_like' && ml.prediction !== 'phishing_like') ||
      typeof ml.phishing_likelihood !== 'number' ||
      typeof ml.threshold !== 'number')
  ) {
    return false;
  }

  const mlExp = data.ml_explanation;
  if (
    !isPlainObject(mlExp) ||
    typeof mlExp.status !== 'string' ||
    typeof mlExp.signal_band !== 'string' ||
    typeof mlExp.summary !== 'string' ||
    typeof mlExp.interpretation !== 'string' ||
    typeof mlExp.score_contribution !== 'number'
  ) {
    return false;
  }

  const rep = data.reputation;
  if (
    !isPlainObject(rep) ||
    !VALID_REPUTATION_STATUSES.has(rep.status) ||
    typeof rep.checked !== 'boolean' ||
    typeof rep.cached !== 'boolean' ||
    typeof rep.summary !== 'string' ||
    typeof rep.interpretation !== 'string' ||
    typeof rep.message !== 'string'
  ) {
    return false;
  }
  if (rep.status === 'found') {
    const stats = rep.stats;
    if (
      !isPlainObject(stats) ||
      !isFiniteNonNegInt(stats.malicious) ||
      !isFiniteNonNegInt(stats.suspicious) ||
      !isFiniteNonNegInt(stats.harmless) ||
      !isFiniteNonNegInt(stats.undetected) ||
      !isFiniteNonNegInt(stats.timeout) ||
      !isFiniteNonNegInt(stats.total_engines)
    ) {
      return false;
    }
  }

  if (data.cache !== undefined && data.cache !== null) {
    const cache = data.cache;
    if (
      !isPlainObject(cache) ||
      (cache.status !== 'hit' && cache.status !== 'miss') ||
      typeof cache.cached_at !== 'string' ||
      typeof cache.expires_at !== 'string' ||
      !isFiniteNonNegInt(cache.ttl_seconds)
    ) {
      return false;
    }
  }

  return true;
}

export async function checkBackendHealth({ signal } = {}) {
  let baseUrl;
  try {
    baseUrl = getApiBaseUrl();
  } catch (err) {
    return {
      reachable: false,
      status: 'unconfigured',
      code: 'CONFIG_ERROR',
      detail: err.message,
    };
  }

  const endpoint = `${baseUrl}/api/health`;
  try {
    const response = await fetch(endpoint, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal,
    });
    if (!response.ok) {
      return {
        reachable: false,
        status: 'error',
        detail: `Health check returned HTTP ${response.status}.`,
      };
    }
    const data = await response.json();
    if (
      !isPlainObject(data) ||
      data.status !== 'ok' ||
      typeof data.application !== 'string' ||
      !data.application.trim()
    ) {
      return {
        reachable: false,
        status: 'error',
        detail: 'Unexpected health response from backend.',
      };
    }
    return {
      reachable: true,
      status: 'ok',
      application: data.application,
    };
  } catch (err) {
    if (err && err.name === 'AbortError') {
      throw err;
    }
    return {
      reachable: false,
      status: 'offline',
      detail: 'Backend API is unreachable.',
    };
  }
}

function extractBackendErrorMessage(payload, statusCode) {
  if (payload && typeof payload === 'object') {
    if (typeof payload.detail === 'string' && payload.detail.trim()) {
      return payload.detail;
    }
    if (Array.isArray(payload.detail) && payload.detail.length > 0) {
      const first = payload.detail[0];
      if (first && typeof first.msg === 'string') {
        return first.msg;
      }
    }
  }
  if (statusCode === 503) {
    return 'Backend analyzer configuration is currently unavailable.';
  }
  if (statusCode >= 500) {
    return 'The backend encountered an unexpected server error while analyzing the URL.';
  }
  return `Analysis request failed with HTTP ${statusCode}.`;
}

export async function analyzeUrl({ url, includeReputation = false, signal } = {}) {
  const baseUrl = getApiBaseUrl();
  const endpoint = `${baseUrl}/api/analyze`;
  let response;

  try {
    response = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({
        url,
        include_reputation: Boolean(includeReputation),
      }),
      signal,
    });
  } catch (err) {
    if (err && err.name === 'AbortError') {
      throw err;
    }
    throw new ApiClientError(
      'Unable to connect to the backend analysis server. Verify the FastAPI service is running.',
      { code: 'NETWORK_ERROR' }
    );
  }

  let payload = null;
  try {
    payload = await response.json();
  } catch {
    throw new ApiClientError(
      `Backend returned non-JSON response (HTTP ${response.status}).`,
      { status: response.status, code: 'INVALID_JSON' }
    );
  }

  if (!response.ok) {
    throw new ApiClientError(extractBackendErrorMessage(payload, response.status), {
      status: response.status,
      code: response.status === 400 || response.status === 422 ? 'VALIDATION_ERROR' : 'HTTP_ERROR',
    });
  }

  if (!validateAnalyzeResponseShape(payload)) {
    throw new ApiClientError(
      'Backend returned an unexpected or incomplete analysis response format.',
      { status: response.status, code: 'INVALID_RESPONSE_SHAPE' }
    );
  }

  return payload;
}

function validateHistoryItemShape(item) {
  return (
    isPlainObject(item) &&
    typeof item.record_id === 'string' &&
    typeof item.created_at_utc === 'string' &&
    typeof item.safe_url === 'string' &&
    typeof item.hostname === 'string' &&
    typeof item.risk_score === 'number' &&
    VALID_RISK_LEVELS.has(item.risk_level) &&
    typeof item.category_label === 'string' &&
    typeof item.ml_status === 'string' &&
    isFiniteNonNegInt(item.total_findings) &&
    typeof item.reputation_status === 'string' &&
    (item.cache_status === 'hit' || item.cache_status === 'miss')
  );
}

async function requestJson(endpoint, options = {}) {
  let response;
  try {
    response = await fetch(endpoint, {
      ...options,
      headers: {
        Accept: 'application/json',
        ...(options.headers || {}),
      },
    });
  } catch (err) {
    if (err && err.name === 'AbortError') {
      throw err;
    }
    throw new ApiClientError(
      'Unable to connect to the backend analysis server. Verify the FastAPI service is running.',
      { code: 'NETWORK_ERROR' }
    );
  }

  let payload = null;
  try {
    payload = await response.json();
  } catch {
    throw new ApiClientError(
      `Backend returned non-JSON response (HTTP ${response.status}).`,
      { status: response.status, code: 'INVALID_JSON' }
    );
  }

  if (!response.ok) {
    throw new ApiClientError(extractBackendErrorMessage(payload, response.status), {
      status: response.status,
      code: response.status === 400 || response.status === 422 ? 'VALIDATION_ERROR' : 'HTTP_ERROR',
    });
  }

  return { payload, status: response.status };
}

export async function fetchHistory({
  q = '',
  limit = 20,
  offset = 0,
  sort = 'desc',
  signal,
} = {}) {
  const baseUrl = getApiBaseUrl();
  const params = new URLSearchParams({
    limit: String(limit),
    offset: String(offset),
    sort,
  });
  if (q && q.trim()) {
    params.set('q', q.trim());
  }

  const { payload, status } = await requestJson(`${baseUrl}/api/history?${params.toString()}`, {
    method: 'GET',
    signal,
  });

  if (
    !isPlainObject(payload) ||
    !Array.isArray(payload.items) ||
    !payload.items.every(validateHistoryItemShape) ||
    !isFiniteNonNegInt(payload.total)
  ) {
    throw new ApiClientError('Backend returned an unexpected history listing response format.', {
      status,
      code: 'INVALID_RESPONSE_SHAPE',
    });
  }

  return payload;
}

export async function fetchHistoryRecord(recordId, { signal } = {}) {
  const baseUrl = getApiBaseUrl();
  const { payload, status } = await requestJson(
    `${baseUrl}/api/history/${encodeURIComponent(recordId)}`,
    { method: 'GET', signal }
  );

  if (
    !isPlainObject(payload) ||
    !validateHistoryItemShape(payload.record) ||
    !validateAnalyzeResponseShape(payload.analysis)
  ) {
    throw new ApiClientError('Backend returned an unexpected history detail response format.', {
      status,
      code: 'INVALID_RESPONSE_SHAPE',
    });
  }

  return payload;
}

export async function deleteHistoryRecord(recordId) {
  const baseUrl = getApiBaseUrl();
  const { payload, status } = await requestJson(
    `${baseUrl}/api/history/${encodeURIComponent(recordId)}`,
    { method: 'DELETE' }
  );

  if (!isPlainObject(payload) || typeof payload.deleted !== 'boolean') {
    throw new ApiClientError('Backend returned an unexpected delete response format.', {
      status,
      code: 'INVALID_RESPONSE_SHAPE',
    });
  }

  return payload;
}

export async function clearAllHistory() {
  const baseUrl = getApiBaseUrl();
  const { payload, status } = await requestJson(`${baseUrl}/api/history`, {
    method: 'DELETE',
  });

  if (!isPlainObject(payload) || !isFiniteNonNegInt(payload.deleted_count)) {
    throw new ApiClientError('Backend returned an unexpected clear-history response format.', {
      status,
      code: 'INVALID_RESPONSE_SHAPE',
    });
  }

  return payload;
}
