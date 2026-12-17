# ThreatScan — Caching, SQLite History & Tabbed Results Implementation Report

## 1. Architecture Changes

This product improvement extends **ThreatScan** while keeping its existing FastAPI static-analysis pipeline, correlation-aware scoring engine, offline ML classifier, and opt-in VirusTotal integration intact:

- **Backend Persistence Layer (`backend/database/`):** Added an embedded SQLite (`sqlite3`, WAL mode) persistence package separating connection/schema management (`db.py`), privacy sanitization (`privacy.py`), 120-second result caching (`cache_service.py`), and analysis history CRUD/search (`history_service.py`).
- **Backend API Integration (`backend/main.py`, `backend/analyzer/models.py`):** Extended `POST /api/analyze` with in-flight deduplication, 120-second cache lookup/storage, automatic history recording, `cache` metadata (`hit` / `miss`, timestamps, TTL), and `history_record_id`. Added parameterized History REST endpoints and enabled `DELETE` in CORS and `Cache-Control: no-store` on `/api/history*`.
- **Frontend Navigation & Results Workflow (`frontend/src/`):** Replaced inline result sprawl with a compact `ResultSummaryCard`, an auto-opening 6-tab `ResultsModal` reusing existing analytical components, a dedicated SQLite-backed `HistoryPage`, a hover/focus VirusTotal disclosure tooltip, and a slower startup typewriter headline (`58ms` per character).

## 2. Two-Minute Cache Implementation & Key Strategy

- **TTL Configuration:** Controlled via `CACHE_TTL_SECONDS` environment variable (default `120` seconds).
- **Cryptographic Cache Key (`build_cache_key`):** Uses SHA-256 over canonical JSON containing:
  - Normalized scheme (`http` vs `https`), SHA-256 digest of `raw_userinfo` (if present), canonical hostname, port, exact path, raw query string, and fragment (`_normalized_url_hash`).
  - Explicit `include_reputation` boolean (`true` vs `false`) so reputation-disabled and reputation-enabled requests never collide.
  - Config & model fingerprint (`compute_config_fingerprint`) hashing all `AnalyzerConfig` thresholds/datasets and active ML identifier (`model_name:model_version:feature_schema_version` or `"unavailable"`).
- **Correctness & Concurrency:**
  - Per-cache-key mutex (`get_inflight_lock`) prevents duplicate concurrent analyses for identical cache keys.
  - Expired entries (`expires_at_epoch <= now`) are purged atomically on cache reads/writes.
  - Failed analyses (HTTP `400`/`422`/`503`) and transient opt-in VirusTotal outages (`timeout`, `rate_limited`, `unavailable`, `error`) are **not** cached.
  - Cache hits return stored findings, scores, ML assessment, explanations, recommendations, and reputation with `cache.status = "hit"`, `cached_at`, and `expires_at` so freshness/expiry remains visible.

## 3. SQLite Schema (`backend/database/db.py`)

Configured via `THREATSCAN_DB_PATH` (defaulting to `data/threatscan.db`, excluded from Git via `.gitignore` `/data/`):

1. **`analysis_cache`:**
   - Columns: `cache_key` (`TEXT PRIMARY KEY`), `normalized_url_hash`, `include_reputation`, `model_version`, `config_fingerprint`, `response_json`, `cached_at_epoch`, `expires_at_epoch`, `cached_at_utc`, `expires_at_utc`.
   - Index: `idx_analysis_cache_expires` on `expires_at_epoch`.
2. **`analysis_history`:**
   - Columns: `record_id` (`TEXT PRIMARY KEY` UUID), `created_at_utc`, `created_at_epoch`, `safe_url`, `safe_normalized_url`, `scheme`, `hostname`, `registered_domain`, `risk_score`, `risk_level`, `category_label`, `deterministic_score`, `ml_status`, `ml_prediction`, `total_findings`, `reputation_status`, `cache_status`, `include_reputation`, `response_json`.
   - Indexes: `idx_analysis_history_created`, `idx_analysis_history_hostname`, `idx_analysis_history_domain`.

If SQLite cannot be opened or queried, endpoints raise `DatabaseError` and return HTTP `503` without fabricating cache hits or empty history records.

## 4. History API Endpoints

- `GET /api/history?q=&limit=20&offset=0&sort=desc` — Paginated, sortable listing with optional SQL-escaped `LIKE` filtering against `safe_url`, `safe_normalized_url`, `hostname`, and `registered_domain`.
- `GET /api/history/search?q=...` — Dedicated search alias requiring non-empty `q`.
- `GET /api/history/{record_id}` — Validates UUID format (`400` on invalid format, `404` if missing) and returns the summary row alongside the full stored `AnalyzeResponse` without recalculating old results.
- `DELETE /api/history/{record_id}` — Deletes a single history row without invalidating `analysis_cache`.
- `DELETE /api/history` — Clears all `analysis_history` rows without invalidating `analysis_cache`.

## 5. Privacy Decisions (`backend/database/privacy.py`)

Before persisting `AnalyzeResponse` JSON into either `analysis_cache` or `analysis_history`:

- Embedded authority credentials (`user:pass@host` or `token@host`) are masked to `user:***@host` or `***@host` across `safe_url`, `safe_normalized_url`, and stored `parsed_url`.
- Query parameter values matching sensitive parameter names (`token`, `password`, `secret`, `api_key`, `otp`, `session`, `email`, etc.), email-like `@` values, or JWT / 40+ character opaque token strings are replaced with `REDACTED` while keeping parameter names intact.
- Fragment tokens (`#access_token=...`, `#token=...`, `#secret=...`, etc.) are replaced with `REDACTED` in both display URLs and `parsed_url.fragment`.
- Non-sensitive query parameters (such as `?topic=account`) remain searchable. No history records are shared with third-party providers or persisted in browser `localStorage` / `sessionStorage`.

## 6. Frontend Changes

- **Header & Navigation (`Header.jsx`, `App.jsx`):** Added **Inspector** and **History** navigation tabs (`aria-current="page"`) using existing state without adding unnecessary router dependencies.
- **Form Tooltip & Typewriter (`UrlAnalyzerForm.jsx`):** Removed the inline VirusTotal disclosure paragraph and moved it into an accessible hover/focus tooltip (`role="tooltip"`); slowed hero typewriter speed from `34ms` to `58ms` per character.
- **Compact Summary Card (`ResultSummaryCard.jsx`):** Renders safe URL, warning level badge, cache badge (`Newly Analyzed` vs `Retrieved from Cache`), numeric score meter, ML/findings/reputation highlights, and **Open Detailed Report** action.
- **6-Tab Detailed Modal (`ResultsModal.jsx`):** Auto-opens after analysis (and reopens from `ResultSummaryCard` or `HistoryPage`), supports `Escape`, backdrop click, focus trap, focus restoration, `ArrowLeft`/`ArrowRight`/`Home`/`End` keyboard tab switching, Pop-Up/Pop-Out animations, and full-width responsive mobile sizing across:
  1. `Overview` (default)
  2. `URL Analysis`
  3. `Security Findings`
  4. `Machine Learning`
  5. `Reputation`
  6. `Recommendations & Score`
- **History Page (`HistoryPage.jsx`):** Server-side search, newest/oldest sort toggle, pagination (`10` records per page), stored report opening, individual record deletion, and accessible **Clear All History** confirmation modal.

## 7. Existing Components Reused

- `ParsedUrlSummary.jsx` (reused in Tab 2)
- `FindingsPanel.jsx` (reused in Tab 3)
- `MlAssessmentCard.jsx` (reused in Tab 4)
- `ReputationCard.jsx` (reused in Tab 5)
- `RecommendationsPanel.jsx` (reused in Tab 6)
- `RiskAssessmentCard.jsx` (refactored with `mode="breakdown"` and reused directly in Tab 6)
- `InfoModal.jsx` (reused for Methodology, Privacy & Limits, and Clear History confirmation)
- `NotificationBanner.jsx`, `ThreatScanIcon.jsx`, `services/api.js`, `utils/urlValidation.js`

## 8. New Files & Modules Created

- Backend: `backend/database/__init__.py`, `backend/database/db.py`, `backend/database/privacy.py`, `backend/database/cache_service.py`, `backend/database/history_service.py`, `backend/tests/conftest.py`, `backend/tests/test_cache_and_history.py`
- Frontend: `frontend/src/utils/statusLabels.js`, `frontend/src/components/ResultSummaryCard.jsx`, `frontend/src/components/ResultsModal.jsx`, `frontend/src/components/HistoryPage.jsx`

## 9. Tests Actually Executed & Actual Results

1. **Full Backend Pytest Suite (`.\backend\.venv\Scripts\python.exe -m pytest backend/tests`):**
   - **Passed:** `196 passed, 2 warnings in 11.62s` (includes `9` new tests in `test_cache_and_history.py` covering cache hit/miss, skipped re-evaluation, controlled clock 120s TTL expiry & cleanup, cache-key isolation, concurrent writes, restart persistence, History CRUD/search/pagination, SQL injection safety, credential/token/fragment redaction, and HTTP `503` behavior on SQLite failure).
2. **Frontend Lint (`Set-Location frontend; npm run lint`):**
   - **Passed:** `oxlint` — `Found 0 warnings and 0 errors` (`23 files`, `104 rules`).
3. **Frontend Unit & Component Tests (`Set-Location frontend; npm test`):**
   - **Passed:** `vitest run` — `Test Files 1 passed (1)`, `Tests 22 passed (22)` (covering tooltip disclosure, summary card cache vs newly analyzed indicators, 6-tab switching & keyboard `ArrowRight`, modal Escape/reopen, History listing/search/open/clear-confirm).
4. **Frontend Production Build (`Set-Location frontend; npm run build`):**
   - **Passed:** `vite build` (`2247 modules transformed`, built in `626ms`, `dist/assets/index-Bqx97X4q.css 38.87 kB`, `dist/assets/index-cI0w5eiY.js 298.77 kB`).
5. **Real Live Integration & Browser E2E Suite (Playwright Chrome headless `159.0.8154.60` vs. live Uvicorn `127.0.0.1:8016` + SQLite DB + Vite `127.0.0.1:5180`):**
   - **Passed:** `ALL_V2_E2E_PASSED` (`Duration: 28s`), verifying startup tooltip hover disclosure, automatic tabbed modal opening & all 6 tabs, Escape close + Summary Card reopen, cache miss -> hit within 120s, real Uvicorn process restart retaining cache hit and history, Privacy redaction in History UI (`alice:***@example.com`, `token=REDACTED`), History search/open/single delete/clear all confirmation, zero horizontal overflow on `375x812` mobile (`scrollWidth === 375`), `localStorage`/`sessionStorage` lengths `0`, zero page errors, and zero submitted URLs in console logs.

## 10. Known Limitations

- Live VirusTotal production lookups (`found` / `not_found`) remain unverified against VirusTotal servers because `VIRUSTOTAL_API_KEY` is not configured locally.
- Cached responses with `include_reputation=true` return the reputation snapshot captured at cache write time (bounded to 120 seconds by `CACHE_TTL_SECONDS`, with `cached_at` and `expires_at` exposed in API metadata and Overview tab).
- Single-instance SQLite WAL locking handles moderate local concurrency cleanly, though high-write multi-worker deployments would eventually require client-server storage outside this local MVP scope.
