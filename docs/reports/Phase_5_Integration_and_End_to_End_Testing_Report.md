# Phase 5 Report — Integration, Mock/Fallback Audit & End-to-End Testing

## 1. Repository-Wide Mock & Fallback Audit

An exhaustive scan and source review was performed across all production code in `frontend/src/` and `backend/` (excluding `.venv`, `node_modules`, test suites, and compiled `dist`).

### Findings Discovered & Resolved

| Location | Lines (Before Edit) | Finding Type | Resolution |
|---|---|---|---|
| `frontend/src/services/api.js` | `10-19` (`DEFAULT_API_BASE_URL = 'http://127.0.0.1:8000'`) | Silent hardcoded backend URL fallback when `VITE_API_BASE_URL` is unset | **Removed.** `getApiBaseUrl()` now requires an explicit `http://` or `https://` `VITE_API_BASE_URL` and throws `ApiClientError` (`CONFIG_ERROR`) when missing/invalid. |
| `frontend/src/services/api.js` | `30-51`, `79` (`data.application \|\| ...`) | Shallow response shape check + fallback application string on `/api/health` | **Hardened.** `checkBackendHealth()` requires a non-empty `application` string and `status === 'ok'`; `validateAnalyzeResponseShape()` validates all required `AnalyzeResponse` fields, including nested `parsed_url`, `findings`, `explanations`, `recommendations`, `risk_assessment`, `ml_assessment`, `ml_explanation`, and `reputation` (including `stats` when `status === 'found'`). |
| `frontend/src/components/UrlAnalyzerForm.jsx`, `frontend/src/App.jsx`, `frontend/src/App.css` | `UrlAnalyzerForm.jsx:3-14, 132-150`; `App.jsx:73-77, 172`; `App.css:359-395` | Predefined clickable demo URL chips (`SAMPLE_URLS`: ordinary Wikipedia sample and suspicious PayPal-style synthetic sample) | **Removed** `SAMPLE_URLS`, `.samples-row`, `handleLoadSample`, and `onLoadSample` from production UI. Only an ordinary format placeholder (`https://example.com/login`) remains. |
| `frontend/src/components/RiskAssessmentCard.jsx` | `36, 38, 99-103` | Fallback defaults (`\|\| 100`, `\|\| []`, `'Unavailable (0 pts)'`) | **Removed.** Uses verified `riskAssessment.max_score`, `riskAssessment.scoring_basis.groups`, and displays `'Unavailable (not applied)'` when ML is unavailable instead of displaying `0 pts`. |
| `frontend/src/components/MlAssessmentCard.jsx` | `92, 99` | Silent `?? 0` and `'offline'` / `'n/a'` fallbacks | **Removed.** Renders validated backend values directly (`mlExplanation.score_contribution`, `mlAssessment.model_name`, optional `feature_schema_version`). |
| `frontend/src/components/ReputationCard.jsx` | `14-16, 44, 75` | `\|\| 'not_requested'`, `\|\| 0`, `\|\| reputation.message` fallbacks and `'Not Checked'` unknown default | **Removed.** Reads `reputation.status`, `reputation.stats`, and `reputation.summary` directly; renders `'Unknown Status'` if an unexpected status ever appeared. |
| `frontend/src/App.jsx`, `frontend/src/components/Header.jsx` | Health/error handling | Only handled `ok`, `checking`, `offline` | **Added explicit `unconfigured` state** (`API Unconfigured` badge + `API Configuration Required` alert banner) so missing/invalid `VITE_API_BASE_URL` never silently masquerades as offline or online. |

### Backend Audit Summary (`backend/`)

- `backend/analyzer/config.py`: Raises `ConfigurationError` (HTTP `503`) when any JSON reference dataset is missing or invalid; zero silent data fallbacks.
- `backend/ml/phishing_classifier.py`: Raises `MLArtifactError` on missing/corrupt/hash-mismatched artifacts; `backend/main.py` surfaces explicit `MLAssessment(status="unavailable", ...)` rather than inventing scores.
- `backend/analyzer/scorer.py`: `DEFAULT_FALLBACK_SEVERITY_WEIGHTS` is a configurable severity-to-point rule weight table inside the scoring algorithm for unrecognized rule IDs, not a fake response fallback. Retained.
- `backend/analyzer/explanations.py`: `_build_generic_explanation()` safely formats unknown future rule IDs from the actual `Finding` object without inventing content. Retained.
- `backend/intelligence/reputation.py`: Returns explicit states (`not_requested`, `not_configured`, `skipped_sensitive_url`, `found`, `not_found`, `rate_limited`, `timeout`, `unavailable`, `error`). No mock provider responses exist.

### Test-Only Mocks Deliberately Retained

- `frontend/src/App.test.jsx` (`vi.spyOn(globalThis, 'fetch')` and `makeMockAnalyzeResponse`) — isolated to Vitest unit/component tests for deterministic testing of UI state transitions, all 9 VirusTotal reputation status displays, ML unavailable/borderline rendering, incomplete-response rejection, and missing `VITE_API_BASE_URL` behavior. Never imported by application runtime code.
- `backend/tests/test_reputation.py` (`httpx.MockTransport`) — isolated HTTP transport doubles for testing VirusTotal `200`/`404`/`429`/`500`/timeout handling without outbound API calls or real keys.

## 2. API Configuration Changes

- Updated `frontend/.env.example` to document that `VITE_API_BASE_URL` is mandatory with no hardcoded runtime fallback and provided setup instructions (`Copy-Item frontend/.env.example frontend/.env`).
- Created local `frontend/.env` (`VITE_API_BASE_URL=http://127.0.0.1:8000`) and verified via `git check-ignore -v frontend/.env` that root `.gitignore` excludes it from version control.

## 3. Live Frontend-to-Backend E2E Verification (Playwright + Real Servers)

Executed real FastAPI (`uvicorn backend.main:app --host 127.0.0.1 --port 8015`, `VIRUSTOTAL_API_KEY=""`, `CORS_ORIGINS="http://127.0.0.1:5179"`) paired with live Vite dev server (`http://127.0.0.1:5179`, `VITE_API_BASE_URL="http://127.0.0.1:8015"`) driven by headless Chrome (`159.0.8154.60`) via Playwright (`phase5_browser_e2e.py`).

### Observed Live E2E Scenario Results

| Scenario | Test Case | Observed Outcome |
|---|---|---|
| Initial Load | `http://127.0.0.1:5179` | Title `PHISH//GUARD — Phishing URL Awareness Checker`, header badge `API Online`, consent checkbox unchecked (`false`), zero sample chips (`0`), zero emojis in page text. |
| **Scenario A & C** | `https://www.wikipedia.org` (consent OFF) | Sent `{"url": "https://www.wikipedia.org", "include_reputation": false}`. HTTP `200`: score `0`, `Low Warning Level`, `0` findings, ML `benign_like`, reputation `Not Requested (Opt-in Off)` (`not_requested`). |
| **Scenario B** | `http://paypal-login.security-check.example.com/verify-account` (consent OFF) | HTTP `200`: score `55`, `High Warning Level`, `4` findings (`POTENTIAL_BRAND_IMPERSONATION`, `EXCESSIVE_SUBDOMAINS`, `INSECURE_HTTP_SCHEME`, `SUSPICIOUS_PATH_OR_QUERY`), ML `phishing_like`, reputation `not_requested`. Expandable `Score calculation breakdown` table verified. |
| **Scenario D** | `https://www.wikipedia.org` (consent ON, no VT API key) | Sent `include_reputation: true`. HTTP `200`: UI rendered `Not Configured` (`not_configured`) with zero fabricated VT statistics. |
| **Scenario E** | `http://alice:SuperSecretCred99@example.com/login` (consent ON) | HTTP `200`: local static analysis completed (`AUTHORITY_USERINFO`, `INSECURE_HTTP_SCHEME`, `SUSPICIOUS_PATH_OR_QUERY`; `normalized_url` masked password to `http://alice:***@example.com/login`), UI rendered `Skipped (Embedded Credentials)` (`skipped_sensitive_url`), and `SuperSecretCred99` never appeared in reputation JSON. |
| **Scenario F** | Invalid inputs (`""`, `"example.com"`, `"javascript:alert(1)"`, `"http://"`) + **Clear** | Client validation alerts displayed cleanly while preserving each user input string. Clicking **Clear** emptied input and restored `Ready to Inspect a Link Safely`. |
| **Modals & Keyboard** | **Methodology** & **Privacy & Limits** | `Methodology` locked body scroll (`overflow: hidden`), closed on `Escape`, unlocked body scroll, and restored focus to the `Methodology` button. `Privacy & Limits` closed via backdrop click. |
| **Mobile Layout** | `375x812` viewport with real `High Warning Level` results | `document.documentElement.scrollWidth === 375`, `window.innerWidth === 375` — zero horizontal overflow. |
| **Scenario G** | Backend stopped -> Analyze -> Backend restarted -> Retry + Analyze | Stopping backend showed `Unable to connect to the backend analysis server` alert, `API Offline` badge, preserved `https://www.wikipedia.org` in input, and rendered no `.risk-card`. Restarting backend and clicking **Retry backend health check** restored `API Online` and succeeded with `Low Warning Level`. |
| **Scenario H** | Controlled incomplete response (`{"url": "https://www.wikipedia.org", "risk_assessment": {"score": 0}}`) | Intercepted via Playwright route; frontend rejected incomplete payload, showed `"Backend returned an unexpected or incomplete analysis response format."`, rendered zero `.risk-card` elements, and preserved user input. |

## 4. Security & Privacy Audit Results

- **Browser Storage:** Verified `localStorage.length === 0` and `sessionStorage.length === 0` after multiple submissions in live browser session.
- **Console Leakage:** Confirmed zero submitted URLs or credentials appeared in browser console logs (`submitted_urls_in_console: false`, `page_errors_count: 0`; the single `[error]` console entry occurred when Chrome logged `ERR_CONNECTION_REFUSED` during Scenario G's simulated backend outage).
- **Safe URL Handling:** Pattern scan across `frontend/src/` and `backend/` confirmed zero `dangerouslySetInnerHTML`, `innerHTML`, `localStorage`, `sessionStorage`, or `console.log` calls in production runtime code. Submitted URLs are rendered purely as text/monospace spans, never clicked or opened.
- **Secrets & Opt-In:** `.gitignore` ignores `frontend/.env` (`git check-ignore -v frontend/.env` confirmed); `VIRUSTOTAL_API_KEY` stays strictly in backend env; VirusTotal opt-in defaults to `false`.

## 5. Actual Commands Executed & Results

1. **Frontend Lint (`Set-Location frontend; npm run lint`):**
   - **Passed** (`oxlint` — `Found 0 warnings and 0 errors` on `18` files).
2. **Frontend Isolated Unit/Component Tests (`Set-Location frontend; npm test`):**
   - **Passed** (`vitest run` — `Test Files 1 passed (1)`, `Tests 18 passed (18)` in `frontend/src/App.test.jsx`, including missing `VITE_API_BASE_URL` config error and incomplete payload rejection).
3. **Frontend Production Build (`Set-Location frontend; npm run build`):**
   - **Passed** (`vite build` — `2242 modules transformed`, built in `734ms`, `dist/assets/index-vhDlji_3.css 19.50 kB`, `dist/assets/index-wSFpgCSt.js 267.19 kB`).
4. **Backend Unit & FastAPI API Integration Suite (`.\backend\.venv\Scripts\python.exe -m pytest backend/tests`):**
   - **Passed** (`174 passed, 2 warnings in 2.95s`, including `4` new API tests in `backend/tests/test_api.py` covering CORS, punycode/shortener/long URLs, opt-in `not_configured`, and credential-bearing `skipped_sensitive_url`).
5. **Live Playwright Browser E2E Suite (`python ...\scratch\phase5_browser_e2e.py`):**
   - **Passed** (`ALL_E2E_PASSED` across Initial Load, Scenarios A–H, modal Escape/focus/backdrop, `375x812` mobile overflow check, and privacy/storage checks against real Uvicorn + Vite + headless Chrome).

## 6. Remaining Issues & Limitations

- Live E2E with a genuine `VIRUSTOTAL_API_KEY` (`found` / `not_found` against VirusTotal production servers) was not executed because no API key is configured in this environment (`found` / `not_found` parsing and UI rendering remain covered by backend `MockTransport` and frontend component tests).
- `backend/analyzer/models.py` retains `"not_checked"` inside the `ReputationStatus.status` `Literal` union for schema backward compatibility, though current runtime paths emit `"not_requested"`, `"not_configured"`, `"skipped_sensitive_url"`, etc.
- Live visual checks used Playwright headless Chrome (`159.0.8154.60`) rather than interactive manual inspection via Chrome DevTools MCP (`DevToolsActivePort` remained disabled in the user's running Chrome profile).
