# Phase 4 Report — PHISH//GUARD React Frontend and Dashboard

## 1. Purpose of the Module

The Phase 4 frontend provides the user-facing **PHISH//GUARD** cybersecurity awareness dashboard built with **React.js + Vite (JavaScript + CSS)** under the **Obsidian Protocol** visual identity. It enables users to submit HTTP/HTTPS URLs for static inspection, opt in explicitly to external VirusTotal reputation lookups, examine heuristic warning scores and per-rule explanations returned by the FastAPI backend, inspect parsed URL structure, review the offline machine-learning advisory assessment, and follow safe-browsing recommendations without ever opening or visiting submitted websites.

## 2. Role in the Application

- Serves as the presentation layer strictly consuming genuine FastAPI responses from `GET /api/health` and `POST /api/analyze`.
- Enforces the backend-authoritative rule: never calculates heuristic risk scores independently, never invents threat intelligence or ML predictions, and never displays fabricated statistics or "100% safe" assurances.
- Enforces user privacy by defaulting external VirusTotal reputation lookup to OFF, preserving URL input without silent mutation, never storing submitted URLs in browser storage, never logging submitted URLs to the console, and never automatically fetching, previewing, or opening user-submitted links.

## 3. Internal Architecture

### Visual Identity — Obsidian Protocol

CSS design tokens defined in `frontend/src/index.css`:

- **Surfaces:** `--bg-main: #111311`, `--bg-secondary: #181B16`, `--bg-card: #20231D`, `--bg-elevated: #272B23`
- **Primary Accent:** `--accent-lime: #C6F36A` (hover `#D4F884`, contrast text `#111311`), used selectively for primary actions, active toggles, and key highlights.
- **Text Hierarchy:** `--text-primary: #F4F4EC`, `--text-secondary: #A2A69B`, `--text-muted: #777D70`
- **Semantic Risk & Status Palette:** Restrained green (`#5EE088`), warm amber (`#F5BA42`), muted coral/orange (`#F38B4D`), controlled red (`#F26B6B`), neutral grey (`#B8BDB0`), and informational muted blue (`#8BB8E8`) — always paired with explicit text labels and Lucide vector icons (zero emojis anywhere in the UI).
- **Accessibility & Motion:** `prefers-reduced-motion` respected in `frontend/src/index.css`; responsive CSS grid breakpoints at `900px` and `600px` in `frontend/src/App.css`.

### Component Structure

- `frontend/src/App.jsx` — Root application state, health polling via `checkBackendHealth()`, submission lifecycle with `AbortController` duplicate-submit protection, empty/loading/error/results states, and **Detection Methodology** + **Privacy & Limitations** modal dialogs.
- `frontend/src/services/api.js` — `getApiBaseUrl()` (`VITE_API_BASE_URL` or `http://127.0.0.1:8000`), `ApiClientError`, `validateAnalyzeResponseShape()`, `checkBackendHealth()`, and `analyzeUrl()`.
- `frontend/src/utils/urlValidation.js` — Client-side pre-flight validation (`validateUrlInput()`, `MAX_URL_LENGTH = 2048`) enforcing explicit `http://` / `https://`, rejecting control/whitespace characters and unsafe schemes without mutating input, plus `getRiskTokenKey()`.
- `frontend/src/components/Header.jsx` — `PHISH//GUARD` brand mark, navigation (`Inspector`, `Methodology`, `Privacy & Limits`), real `API Online` / `Checking API` / `API Offline` indicator with manual retry button.
- `frontend/src/components/UrlAnalyzerForm.jsx` — Hero section ("Don't trust the link. Inspect it."), labeled URL input, **Analyze URL** & **Clear** controls, validation alert, explicit VirusTotal opt-in checkbox (OFF by default) with disclosure copy, and two helper sample buttons (`https://www.wikipedia.org` and synthetic `http://paypal-login.security-check.example.com/verify-account`).
- `frontend/src/components/NotificationBanner.jsx` — Accessible inline alert/status banner for network, server, or non-field errors (preserving user URL input on failure).
- `frontend/src/components/RiskAssessmentCard.jsx` — Heuristic risk meter (`score / max_score`), risk level badge, category label, deterministic vs. advisory ML score breakdown, uncertainty note, and expandable **Score calculation breakdown** table showing evidence-group caps.
- `frontend/src/components/MlAssessmentCard.jsx` — Advisory offline lexical classifier summary, `phishing_like` / `benign_like` / `borderline` / `Model Unavailable` states, calibrated score, operating threshold, score contribution, model name, and feature schema version.
- `frontend/src/components/ReputationCard.jsx` — Displays all 9 backend reputation statuses (`found`, `not_found`, `not_requested`, `not_configured`, `skipped_sensitive_url`, `rate_limited`, `timeout`, `unavailable`, `error`), VirusTotal engine breakdown (`malicious`, `suspicious`, `harmless`, `undetected`, `total_engines`), UTC timestamp, and cache indicator.
- `frontend/src/components/FindingsPanel.jsx` — Structured deterministic warning list showing severity badge, rule ID, applied point contribution, plain-language detection/reason/precaution sections, observed evidence chips, or an honest empty state clarifying that zero warnings never guarantees safety.
- `frontend/src/components/ParsedUrlSummary.jsx` — Monospace read-only decomposition grid (`original_url`, `normalized_url`, `scheme`, `hostname`, `registered_domain`, `subdomain`, `public_suffix`, `port`, `path`, `query_parameter_names`, `url_length`, IP/credential indicators).
- `frontend/src/components/RecommendationsPanel.jsx` — Safe-browsing precautions and explicit scope disclaimer from the backend response.
- `frontend/src/components/InfoModal.jsx` — Accessible dialog supporting `Escape` close, backdrop click close, body scroll lock, keyboard `Tab`/`Shift+Tab` focus trap, and focus restoration to the triggering element on close.
- `frontend/src/components/Footer.jsx` — Brand reminder and links to Methodology / Privacy & Limits modals.

## 4. End-to-End Data Flow

1. On mount, `App.jsx` calls `checkBackendHealth()` against `GET /api/health` to show the real backend reachability badge (`API Online`, `Checking API`, or `API Offline`).
2. User enters or pastes a URL and chooses whether to enable the **Check existing VirusTotal reputation** checkbox (`includeReputation`, defaulting to `false`).
3. On submit, `validateUrlInput()` verifies length, absence of control/whitespace characters, and explicit `http://` or `https://` scheme before sending a `POST /api/analyze` JSON payload `{ url, include_reputation }`.
4. While in-flight, inputs and submit actions disable and an `AbortController` guards against overlapping requests; clicking **Clear** aborts any pending flight cleanly.
5. Responses are shape-checked with `validateAnalyzeResponseShape()` and rendered directly into the result components without frontend rescoring or mutation.
6. Validation errors (HTTP `400`/`422`) or connectivity/server errors surface clear messages while preserving the user's input text.

## 5. Error Handling & Edge Cases

- **Client validation failures:** Missing scheme (`example.com`), unsupported schemes (`javascript:alert(1)`, `file:///etc/passwd`, `data:...`), whitespace/control characters, or oversized input (`> 2048` chars) display an inline `role="alert"` message without sending a network request.
- **Backend HTTP & network errors:** `ApiClientError` distinguishes `VALIDATION_ERROR`, `NETWORK_ERROR`, `INVALID_JSON`, `INVALID_RESPONSE_SHAPE`, and `HTTP_ERROR` (including `503` analyzer config errors), displays helpful guidance, and preserves `urlInput` so users do not lose their input.
- **ML & Reputation fallback visibility:** Unavailable ML models render an explicit neutral status rather than hiding or zero-faking confidence; all 9 VirusTotal reputation states render distinct labels and honest non-safety interpretations.

## 6. Security & Privacy Considerations

- **No active URL fetching or previews:** No `<iframe>`, link-preview fetch, favicon fetch, or clickable `<a href>` link to user-submitted URLs is rendered anywhere in the frontend.
- **No secrets in frontend:** `VIRUSTOTAL_API_KEY` stays strictly in the backend environment; only `VITE_API_BASE_URL` is configured client-side (`frontend/.env.example`).
- **Privacy-preserving client behavior:** No `localStorage` or `sessionStorage` persistence for submitted URLs; no `console.log` of URL inputs or query parameters; explicit consent disclosure prior to enabling `include_reputation`.

## 7. Dependencies Added & Configuration

In `frontend/package.json`:

- Runtime dependency: `lucide-react` (`^1.93.0`) for consistent vector icons (no emojis).
- Dev/test dependencies: `vitest` (`^4.1.12`), `@testing-library/react` (`^16.3.3`), `@testing-library/jest-dom` (`^6.9.1`), `jsdom` (`^29.1.1`).
- Updated `frontend/vite.config.js` with `test` configuration (`environment: 'jsdom'`, `setupFiles: './src/setupTests.js'`) and added `"test": "vitest run"` in `frontend/package.json`.
- Created `frontend/.env.example` with `VITE_API_BASE_URL=http://127.0.0.1:8000`.

## 8. Actual Verification Results

### Executed & Passed

1. **Frontend Lint (`npm run lint` via `oxlint`):**
   - Result: **Passed** — `Found 0 warnings and 0 errors` (`Finished in 51ms on 18 files with 104 rules`).
2. **Frontend Unit & Component Tests (`npm test` via `vitest run`):**
   - File: `frontend/src/App.test.jsx` (`16 tests`)
   - Result: **Passed** — `Test Files 1 passed (1)`, `Tests 16 passed (16)` (`610ms` tests, `3.57s` total).
   - Covered behaviors (with mocked `fetch` responses matching real FastAPI schemas):
     - Backend health status (`API Online` and `API Offline`).
     - VirusTotal consent checkbox defaults to unchecked (`include_reputation: false`).
     - Client-side validation for empty input, missing scheme, and unsafe `javascript:` scheme without sending network calls.
     - Ordinary & suspicious analysis rendering (score, level, deterministic vs. ML breakdown, findings, explanations, evidence chips, recommendations).
     - Preserving submitted URL input after backend/network failure and allowing Reset/Clear.
     - Methodology modal opening, `Escape` key dismissal, and focus restoration to trigger button.
     - All 9 VirusTotal reputation statuses (`found`, `not_found`, `not_requested`, `not_configured`, `skipped_sensitive_url`, `rate_limited`, `timeout`, `unavailable`, `error`).
     - Unavailable and borderline ML advisory states.
3. **Frontend Production Build (`npm run build` via `vite build`):**
   - Result: **Passed** — `2242 modules transformed`, built in `728ms` (`dist/index.html 0.49 kB`, `dist/assets/index-DntFF-ed.css 19.92 kB`, `dist/assets/index-vIpFAbs2.js 264.71 kB`).
4. **Backend Regression Suite (`.\backend\.venv\Scripts\python.exe -m pytest backend/tests`):**
   - Result: **Passed** — `170 passed, 2 warnings in 13.00s` (confirming Phase 0–3 backend remains intact with no unintended changes).

### Attempted & Blocked (Not Executed)

- **Automated Live Chrome Browser Verification (Desktop `1280x800` & Mobile `375x812`):**
  - Attempted to start `uvicorn` (`127.0.0.1:8000`) and `vite` (`127.0.0.1:5173`), both reporting existing local processes already listening on ports `8000` and `5173`.
  - Invoked browser verification subagent (`Chrome DevTools MCP`), which failed immediately because Chrome remote debugging was not active on this machine:
    `Could not find DevToolsActivePort for chrome at C:\Users\Mohd-Saad\AppData\Local\Google\Chrome\User Data\DevToolsActivePort (ENOENT)`.
  - Consequently, live visual rendering, computed viewport scroll-width measurements in Chrome, and end-to-end live browser screenshots were **not executed** in this environment and are deferred to Phase 5 / manual browser check.

## 9. Manual Browser Verification Instructions

1. Start the FastAPI backend from the repository root:
   ```powershell
   .\backend\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
   ```
2. Start the React + Vite frontend in a second terminal:
   ```powershell
   cd frontend
   npm run dev
   ```
3. Open `http://localhost:5173/` (or `http://127.0.0.1:5173/`) in a browser and confirm:
   - Header displays **API Online** and the VirusTotal consent checkbox is **OFF**.
   - Analyze `https://www.wikipedia.org` (reputation OFF): score `0 / 100`, `Low`, `not_requested`.
   - Analyze `http://paypal-login.security-check.example.com/verify-account` (reputation OFF): `High` warning level, structured findings, ML advisory assessment, `not_requested`.
   - Toggle VirusTotal consent ON and re-analyze `https://www.wikipedia.org`: verify `not_configured` (when `VIRUSTOTAL_API_KEY` is unset) or real lookup data if configured.
   - Test `javascript:alert(1)`: confirm client validation alert appears while preserving the input text, then click **Clear**.
   - Open **Methodology** and **Privacy & Limits** modals, test closing via `Escape` and clicking outside, and verify focus returns to the opening control.
   - Open DevTools responsive device mode (`375x812`) and verify zero horizontal page overflow.

## 10. Known Limitations

- Live automated Chrome visual & responsive layout testing could not run because `DevToolsActivePort` / Chrome remote debugging was unavailable.
- Component tests in `vitest` use mocked `fetch` payloads rather than a live running FastAPI process; full frontend-to-backend E2E integration testing in a running browser/Playwright/HTTP environment is scheduled for **Phase 5**.
