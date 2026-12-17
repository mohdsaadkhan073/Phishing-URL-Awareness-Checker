# Phase 6 Report — Security Review and Refinement

## 1. Executive Summary

A targeted, evidence-based security and privacy review was conducted across the complete **PHISH//GUARD** application (`backend/` FastAPI services, static URL analyzer, ML inference wrapper, VirusTotal lookup module, and the `frontend/` React + Vite dashboard).

The review identified **five confirmed weaknesses** (three Medium-severity privacy, ML integrity/reliability, and BiDi UI-spoofing issues; two Low-severity credential masking and defense-in-depth HTTP header issues) plus several informational observations and deployment-level recommendations. All five confirmed findings were resolved with minimal, localized code changes and verified via added regression tests across `187` backend pytest cases, `20` Vitest component cases, `oxlint`, production `vite build`, and live Playwright browser E2E checks.

No application can be guaranteed completely secure, and static URL heuristics cannot prove a website is safe; remaining limitations and deployment recommendations are documented in Sections 7–11.

## 2. Scope of the Security Review

Reviewed Areas (Phase 6 A–F):

1. **URL Input & Parsing Security:** Scheme allowlisting, authority parsing, IDNA/punycode, IPv4/IPv6 validation, control/BiDi/zero-width characters, length limits, and parser/analyzer parity.
2. **VirusTotal Integration Security & Privacy:** API key isolation, opt-in default, GET-only lookup behavior, redirect prevention, sensitive parameter/fragment disclosure, caching, and error isolation.
3. **Backend API Security:** Pydantic validation, internal exception masking, CORS allowlisting, security headers, cache-control headers, dataset validation, and resource bounds.
4. **Frontend Security:** User-supplied URL text rendering (XSS absence), `no-referrer`, response shape validation, absence of browser storage persistence, absence of console URL leakage, and explicit env configuration.
5. **ML & Scoring Integrity:** SHA-256 verification before `joblib.load()`, feature-vector and `predict_proba()` bounds/finiteness checks, scoring threshold invariants, and non-finite fallback behavior.
6. **Logging, Privacy & Local Dependencies:** Absence of URL persistence/tracking and local Python/npm dependency checks.

## 3. Files & Components Inspected

- Backend API & Core Models: `backend/main.py`, `backend/analyzer/models.py`, `backend/analyzer/config.py`, `backend/analyzer/data/*.json`
- URL Parser, Rules, Scorer, Explanations: `backend/analyzer/url_parser.py`, `backend/analyzer/rules.py`, `backend/analyzer/scorer.py`, `backend/analyzer/explanations.py`
- ML Pipeline: `backend/ml/feature_extractor.py`, `backend/ml/phishing_classifier.py`, `backend/ml/model/model_metadata.json`
- External Intelligence: `backend/intelligence/reputation.py`
- Frontend: `frontend/index.html`, `frontend/src/App.jsx`, `frontend/src/services/api.js`, `frontend/src/utils/urlValidation.js`, and components in `frontend/src/components/`
- Dependency Manifests: `backend/requirements.txt`, `frontend/package.json`

## 4. Confirmed Security Findings, Evidence & Fixes Implemented

### Finding 1 — Sensitive Query Parameters & Fragments Sent to VirusTotal on Opt-In Lookup (`Medium`)

- **Affected Files:** `backend/intelligence/reputation.py`, `backend/analyzer/explanations.py`, `backend/main.py`, `frontend/src/components/ReputationCard.jsx`
- **Weakness & Impact:** `lookup_url_reputation()` previously returned `skipped_sensitive_url` only when authority credentials (`username:password@host`) were present. URLs carrying password-reset tokens, API keys, session IDs, personal email addresses, JWTs, opaque Base64 tokens, or OAuth `#access_token=` fragments would be encoded into `generate_virustotal_url_id()` and sent in plaintext Base64 to VirusTotal (`GET /api/v3/urls/{id}`) when a user opted in.
- **Fix Implemented:** Added `_detect_sensitive_url_detail()` combining `AnalyzerConfig.sensitive_param_names` with auth/session/email parameter names (`auth`, `key`, `api_key`, `apikey`, `access_token`, `id_token`, `refresh_token`, `session`, `sessionid`, `sid`, `jwt`, `code`, `reset_token`, `verification_code`, `email`), `@` query values, JWT/opaque 40+ character query values, and sensitive fragment parameters. When matched, external lookup is skipped with `status="skipped_sensitive_url"` and `checked=False` without silently stripping parameters and querying a different URL. `explain_reputation()` and `ReputationCard.jsx` display the skip reason accurately.

### Finding 2 — Optional SHA-256 Metadata Check & Non-Finite ML `NaN`/`Inf` Vulnerability (`Medium`)

- **Affected Files:** `backend/ml/phishing_classifier.py`, `backend/analyzer/models.py`, `backend/analyzer/scorer.py`, `backend/analyzer/explanations.py`
- **Weakness & Impact:**
  1. `OfflinePhishingClassifier.from_directory()` skipped SHA-256 integrity verification whenever `"artifact_sha256"` was omitted or empty in `model_metadata.json`, allowing `joblib.load()` (pickle deserialization) on unverified artifacts.
  2. `predict()` did not check `predict_proba()` shape or `math.isfinite()` / `[0.0, 1.0]` bounds; a `NaN` probability raised an unhandled `ValueError` during `round()` (causing HTTP `500`), while inside `_evaluate_ml_contribution()` in `scorer.py`, `NaN < threshold` evaluated `False` on every threshold branch and awarded **`+15` points (`phishing_like_strong`)**.
- **Fix Implemented:**
  - Enforced a required 64-character hex `"artifact_sha256"` digest before `joblib.load()`, plus finite `[0.0, 1.0]` validation on `recommended_threshold`.
  - Validated `probs` shape (`ndim == 2`, `shape[0] >= 1`, `shape[1] >= 2`) and finite `[0.0, 1.0]` bounds in `predict()`, raising `MLArtifactError` on anomaly so `backend/main.py` degrades safely to `MLAssessment(status="unavailable")`.
  - Added `allow_inf_nan=False, ge=0.0, le=1.0` to `MLAssessment` fields and explicit `math.isfinite()` / `[0.0, 1.0]` guards in `scorer.py` and `explanations.py`.

### Finding 3 — Unicode BiDi Override & Zero-Width Formatting Characters Accepted Outside Hostnames (`Medium`)

- **Affected Files:** `backend/analyzer/url_parser.py`, `frontend/src/utils/urlValidation.js`
- **Weakness & Impact:** Invisible zero-width characters (`\u200b`–`\u200d`, `\ufeff`, `\u2060`) and bidirectional override characters (`\u202a`–`\u202e`, `\u2066`–`\u2069`, `\u200e`, `\u200f`, `\u061c`) in paths, queries, or fragments passed `_validate_basic_input()` and `validateUrlInput()`. An attacker could use `\u202e` (RLO) to visually reverse rendered filenames/segments in analysis summaries (Trojan-Source / UI spoofing).
- **Fix Implemented:** Rejected Unicode `Cc` control characters and `_DISALLOWED_FORMAT_CHARS` / `DISALLOWED_FORMAT_CHARS` consistently across both backend parser and frontend pre-flight validator.

### Finding 4 — Single-Token Authority Userinfo Exposed in `normalized_url` (`Low`)

- **Affected Files:** `backend/analyzer/url_parser.py`
- **Weakness & Impact:** `_build_normalized_url()` previously masked passwords only when `:` appeared in `userinfo` (`user:***@host`), leaving single-token authority credentials (`https://ghp_SecretTokenOnly@example.com/repo`) unmasked in `ParsedURL.normalized_url`.
- **Fix Implemented:** Masked single-token `userinfo` as `***` (`https://***@example.com/repo`) while preserving `username:***@host` masking when `:` is present.

### Finding 5 — Missing Defensive HTTP Security & Anti-Caching Headers (`Low`)

- **Affected Files:** `backend/main.py`, `frontend/index.html`
- **Weakness & Impact:** API responses did not set `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, or `Cache-Control: no-store` on `/api/analyze`, and `frontend/index.html` lacked `<meta name="referrer" content="no-referrer" />`.
- **Fix Implemented:** Added HTTP security middleware in `backend/main.py` emitting `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` on `/api/analyze`; added `<meta name="referrer" content="no-referrer" />` to `frontend/index.html`.

## 5. Informational Observations & Recommendations Intentionally Deferred

- **Content-Security-Policy (CSP) & Reverse-Proxy Rate Limiting (`Informational`):** Enforcing strict CSP via static `<meta http-equiv="Content-Security-Policy">` inside `frontend/index.html` can break Vite HMR inline dev scripts; CSP (`default-src 'self'; connect-src 'self' <backend-origin>`) and IP-level API rate limiting should be configured on the production HTTP reverse proxy/gateway.
- **Unlisted Query Parameter Sensitivity (`Informational`):** Custom non-standard query keys (e.g., `?my_custom_var=short_id`) that are neither in `sensitive_param_names` nor 40+ character base64/JWT tokens or email-like values are still eligible for VirusTotal lookup when opt-in is enabled. Users remain explicitly warned before enabling the toggle.
- **Local Single-User No-Auth Scope (`Informational`):** Adding user accounts or rate-limiting databases was explicitly out of scope per Phase 6 boundaries.
- **Schema Backward Compatibility (`Informational`):** `ReputationStatus.status` in `backend/analyzer/models.py` retains `"not_checked"` in its `Literal` union for backward compatibility, though active runtime paths return `"not_requested"`, `"not_configured"`, `"skipped_sensitive_url"`, etc.

## 6. Privacy & URL-Handling Verification

- **No Automatic Visits / Crawls / Redirects / DNS:** Confirmed `backend/analyzer/`, `backend/ml/`, and `frontend/src/` perform zero HTTP requests or DNS lookups to submitted URLs; `httpx.Client` in `backend/intelligence/reputation.py` sets `follow_redirects=False` and contacts only `https://www.virustotal.com/api/v3/urls/{id}` when explicitly opted in.
- **XSS / DOM Safety:** React renders all submitted URLs, findings, and evidence via standard JSX text escaping; zero occurrences of `dangerouslySetInnerHTML`, `innerHTML`, `eval`, or clickable `<a href>` links pointing to submitted URLs exist in `frontend/src/`.
- **No Browser Storage or Console Logging:** Verified `localStorage.length === 0`, `sessionStorage.length === 0`, zero `console.log` of URLs, and `.gitignore` exclusion of `frontend/.env` (`git check-ignore -v frontend/.env`).

## 7. Dependency Audit Results

- **Python (`.\backend\.venv\Scripts\python.exe -m pip check`):** `No broken requirements found.` (`37` pinned packages in `backend/requirements.txt`). Note: `pip-audit` is not installed offline in `.venv`, so online Python CVE advisory matching was not executed without internet advisory access.
- **Node/npm (`Set-Location frontend; npm audit --offline`):** `found 0 vulnerabilities` against local npm metadata (`npm` online registry advisory fetch was not executed offline).
- **Minimal Dependency Posture:** No new runtime or dev packages were added in Phase 6.

## 8. Tests Added & Actual Verification Results

### New Security Regression Tests Added

- `backend/tests/test_url_parser.py`: BiDi override & zero-width character rejection (`\u202e`, `\u200b`, `\u2066`); single-token `userinfo` masking (`***@example.com`).
- `backend/tests/test_ml.py`: Missing `artifact_sha256` rejection before `joblib.load()`; non-finite (`NaN`) `predict_proba` degradation to `MLArtifactError`.
- `backend/tests/test_scorer_and_explanations.py`: Non-finite `MLAssessment` probability degrades cleanly to `unavailable` / `0` points instead of assigning `+15` points or raising `ValueError`.
- `backend/tests/test_reputation.py` & `backend/tests/test_api.py`: Skipping VirusTotal for sensitive query params (`?token=...`, `?api_key=...`, `?email=...`) and `#access_token=` fragments with zero HTTP requests; security headers and `Cache-Control: no-store` verification on `/api/analyze`.
- `frontend/src/App.test.jsx`: Frontend client rejection of BiDi override characters (`\u202e`); rendering `Skipped (Sensitive Parameters)` cleanly.

### Commands Executed & Actual Results (After Final Code Edits)

1. **Full Backend Pytest Suite:**
   `.\backend\.venv\Scripts\python.exe -m pytest backend/tests`
   -> **Passed:** `187 passed, 2 warnings in 9.91s` (up from `174` tests).
2. **Frontend Lint:**
   `Set-Location frontend; npm run lint`
   -> **Passed:** `oxlint` found `0 warnings and 0 errors` (`18 files`, `104 rules`).
3. **Frontend Unit & Security Tests:**
   `Set-Location frontend; npm test`
   -> **Passed:** `Test Files 1 passed (1)`, `Tests 20 passed (20)` (`vitest run`).
4. **Frontend Production Build:**
   `Set-Location frontend; npm run build`
   -> **Passed:** `vite build` (`2242 modules transformed`, built in `671ms`, `dist/assets/index-vhDlji_3.css 19.50 kB`, `dist/assets/index-Cc2WtvUN.js 267.51 kB`).
5. **Live Browser E2E Verification (Playwright headless Chrome `159.0.8154.60` vs. live Uvicorn `127.0.0.1:8015` + Vite `127.0.0.1:5179`):**
   `python ...\scratch\phase5_browser_e2e.py`
   -> **Passed:** `ALL_E2E_PASSED` (`Duration: 31s`), verifying Scenarios A–H, zero emojis, modal `Escape`/focus/backdrop, `375x812` mobile zero horizontal overflow, `localStorage`/`sessionStorage` lengths `0`, and zero submitted URLs logged to console.

## 9. Remaining Security Limitations

- Live CVE lookups against remote npm/PyPI advisory databases (`npm audit` online / `pip-audit`) were not run because security auditing stayed offline/local.
- Live queries against VirusTotal production servers (`found` / `not_found`) were not run because no `VIRUSTOTAL_API_KEY` is configured locally.
- Static URL analysis inspects only URL syntax, structure, and lexical ML patterns; compromised legitimate domains, newly registered clean domains, and server-side redirect cloaking cannot be detected solely from the URL string.
- No software system can guarantee complete security against unknown parser differentials or future dependency vulnerabilities.
