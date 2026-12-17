/**
 * Backend API client for PHISH//GUARD.
 *
 * Security & Privacy Rules:
 * - Never logs submitted URLs or sensitive parameters to the browser console.
 * - Never visits, previews, or modifies submitted URLs.
 * - Never fabricates fallback responses when the backend is unavailable.
 */

const DEFAULT_API_BASE_URL = 'http://127.0.0.1:8000';

export function getApiBaseUrl() {
  const configured = import.meta.env.VITE_API_BASE_URL;
  const base =
    typeof configured === 'string' && configured.trim()
      ? configured.trim()
      : DEFAULT_API_BASE_URL;
  return base.replace(/\/+$/, '');
}

export class ApiClientError extends Error {
  constructor(message, { status = null, code = 'API_ERROR' } = {}) {
    super(message);
    this.name = 'ApiClientError';
    this.status = status;
    this.code = code;
  }
}

export function validateAnalyzeResponseShape(data) {
  if (!data || typeof data !== 'object') {
    return false;
  }
  const hasCoreObjects =
    typeof data.url === 'string' &&
    data.parsed_url &&
    typeof data.parsed_url === 'object' &&
    Array.isArray(data.findings) &&
    Array.isArray(data.explanations) &&
    Array.isArray(data.recommendations) &&
    data.risk_assessment &&
    typeof data.risk_assessment.score === 'number' &&
    typeof data.risk_assessment.risk_level === 'string' &&
    data.ml_assessment &&
    typeof data.ml_assessment.status === 'string' &&
    data.ml_explanation &&
    typeof data.ml_explanation.status === 'string' &&
    data.reputation &&
    typeof data.reputation.status === 'string';
  return Boolean(hasCoreObjects);
}

export async function checkBackendHealth({ signal } = {}) {
  const endpoint = `${getApiBaseUrl()}/api/health`;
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
    if (!data || data.status !== 'ok') {
      return {
        reachable: false,
        status: 'error',
        detail: 'Unexpected health response from backend.',
      };
    }
    return {
      reachable: true,
      status: 'ok',
      application: data.application || 'Phishing URL Awareness Checker',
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
  const endpoint = `${getApiBaseUrl()}/api/analyze`;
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
