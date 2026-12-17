# Phase 3 — External Threat Intelligence & URL Reputation Integration Report

## 1. Phase 2 Preflight Check & Smallest Correction

Before implementing Phase 3, the Phase 2 group-cap invariant in [scorer.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/scorer.py) was audited:
- **Issue identified:** `DEFAULT_GROUP_CAPS` previously summed to `105` (`hostname_deception=30`, `host_identity_authority=35`, `url_length_and_path=20`, `transport_security=5`, `other=15`), while `RiskAssessment.deterministic_score` and `RiskAssessment.score` enforce `le=100` in [models.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/models.py). Additionally, when `deterministic_score > 85` and `ml_points = 15`, `total_score = 100` could differ from `deterministic_score + ml_score_contribution`.
- **Correction applied:** Reduced `other` cap from `15` to `10` (so all 5 caps sum to `100`), enforced a `MAX_RISK_SCORE = 100` clamp on `deterministic_score` (trimming `per_rule_points` identically if custom configs exceed 100), and set `ml_score_contribution = total_score - deterministic_score`.
- **Verified:** Added `test_all_five_groups_maxed_plus_ml_maintains_score_consistency` in [test_scorer_and_explanations.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/tests/test_scorer_and_explanations.py), confirming `deterministic_score + ml_score_contribution == score <= 100` and `sum(per_rule_points.values()) == deterministic_score`.

---

## 2. Official Provider Documentation & Restrictions

- **Provider:** VirusTotal API v3 (`https://docs.virustotal.com`)
- **Endpoint Used:** `GET https://www.virustotal.com/api/v3/urls/{id}` (read-only existing-report lookup).
  - **Never called:** `POST /api/v3/urls` (URL scan submission). If no record exists (`404`), the service returns `not_found` without submitting the URL.
- **Authentication:** `x-apikey` request header sourced exclusively from backend environment variable `VIRUSTOTAL_API_KEY`.
- **Usage Limits & Terms (Public API):**
  - Free Public API tier is limited to **4 requests/minute** and **500 requests/day**, and is restricted to **non-commercial / academic / personal research use** (commercial or production multi-user deployment requires a VirusTotal Premium/Private API tier).
- **Verified Response Attributes:**
  - `data.attributes.last_analysis_stats`: `malicious`, `suspicious`, `harmless`, `undetected`, `timeout`.
  - `data.attributes.last_analysis_date`: Unix timestamp (UTC) converted to `last_analysis_utc` (ISO-8601).

---

## 3. Environment Configuration & Privacy Behavior

- **Environment Template:** Created [.env.example](file:///c:/Projects/Phishing-URL-Awareness-Checker/.env.example) with placeholder `VIRUSTOTAL_API_KEY=` only. `.env` remains ignored by [.gitignore](file:///c:/Projects/Phishing-URL-Awareness-Checker/.gitignore).
- **Opt-In Default (`include_reputation: bool = False`):**
  - When `False` (default), VirusTotal is never contacted and `reputation.status` is `"not_requested"`.
  - When `True` and the URL has no embedded authority credentials, the normalized URL identifier is sent to VirusTotal (`GET /api/v3/urls/{id}`).
  - If the URL contains embedded authority credentials (`user:pass@`), external lookup is skipped entirely and `reputation.status` is `"skipped_sensitive_url"` (never altering the URL or sending credentials).
  - Complete submitted URLs and API keys are never logged or returned in errors.
  - `httpx.Client` runs with `follow_redirects=False` and explicit timeouts (`connect=3.0s`, `read=7.0s`).

---

## 4. URL Identifier Generation

Implemented in `generate_virustotal_url_id(url)` inside [reputation.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/intelligence/reputation.py):
1. Refuse (`ValueError`) if the URL authority contains embedded `@` userinfo.
2. Encode UTF-8 bytes using RFC 4648 URL-safe Base64 (`base64.urlsafe_b64encode`) and strip trailing `=` padding (`rstrip("=")`), matching VirusTotal v3 documentation.

---

## 5. Reputation States, Schema & Explanation Layer

Implemented in [reputation.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/intelligence/reputation.py), [explanations.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/explanations.py) (`explain_reputation`), and [models.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/models.py) (`ReputationStats`, `ReputationStatus`):

| State | `checked` | Meaning & Interpretation |
|---|---|---|
| `not_requested` | `false` | Opt-in disabled (`include_reputation=false`); no external request made. |
| `not_configured` | `false` | Opt-in enabled, but `VIRUSTOTAL_API_KEY` is unset/blank. |
| `skipped_sensitive_url` | `false` | Opt-in enabled, but URL contains embedded authority credentials; external lookup skipped without modifying the URL. |
| `found` | `true` | Existing VirusTotal report retrieved (`malicious`, `suspicious`, `harmless`, `undetected`, `timeout`, `total_engines`, `last_analysis_utc`). Zero detections explicitly state that clean engine counts do not prove safety. |
| `not_found` | `true` | HTTP `404`; no existing report in VirusTotal. Explicitly states this does not mean the URL is safe. |
| `rate_limited` | `false` | HTTP `429`; no tight retry loop; distinctly not a clean result. |
| `timeout` | `false` | `httpx.TimeoutException`; distinctly not a clean result. |
| `unavailable` | `false` | HTTP `401`/`403`/`5xx` or network error (`ConnectError`); API key never leaked. |
| `error` | `false` | Malformed JSON, missing/invalid stats fields, or unexpected HTTP status. |

---

## 6. Bounded In-Memory Caching

`ReputationCache` in [reputation.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/intelligence/reputation.py):
- Bounded to `max_entries=256` (LRU eviction) with `ttl_seconds=300` (5 minutes).
- Keyed by **SHA-256 of the VirusTotal URL ID** so raw URLs and sensitive query parameters are not stored as cache keys.
- Caches **only** `found` and `not_found` states (never caches errors, timeouts, or rate limits).
- Uses per-key `threading.Lock` (`lock_for_key`) to deduplicate concurrent identical lookups.

---

## 7. Risk-Scoring Integration Decision

**Decision:** Keep VirusTotal `reputation` separate from the Phase 2 `risk_assessment.score` (`0–100`), while surfacing `reputation` prominently alongside its own `summary` and `interpretation` and appending a relevant recommendation in `build_recommendations()` when `malicious > 0` or `suspicious > 0`.

**Rationale:**
- Third-party vendor detection counts are not calibrated probabilities and vary across engines.
- Zero VirusTotal detections or `not_found` must never lower deterministic or ML warnings.
- External outages or missing keys must never alter or break local scoring.

---

## 8. Example API Request & Response

**Request (`POST /api/analyze`):**
```json
{
  "url": "https://www.wikipedia.org",
  "include_reputation": true
}
```

**Response Excerpt (when `VIRUSTOTAL_API_KEY` is not set):**
```json
{
  "url": "https://www.wikipedia.org",
  "risk_assessment": {
    "score": 0,
    "risk_level": "Low",
    "category_label": "Low apparent risk"
  },
  "reputation": {
    "status": "not_configured",
    "provider": "virustotal",
    "checked": false,
    "cached": false,
    "stats": null,
    "summary": "External reputation lookup is not configured on the backend.",
    "interpretation": "No VirusTotal API key is set, so external threat intelligence could not be queried. Local static and ML analyses were completed normally."
  }
}
```

---

## 9. Files Created and Modified

**Created:**
- [.env.example](file:///c:/Projects/Phishing-URL-Awareness-Checker/.env.example)
- [backend/intelligence/reputation.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/intelligence/reputation.py)
- [backend/tests/test_reputation.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/tests/test_reputation.py)
- [docs/reports/Phase_3_Threat_Intelligence_Integration_Report.md](file:///c:/Projects/Phishing-URL-Awareness-Checker/docs/reports/Phase_3_Threat_Intelligence_Integration_Report.md)

**Modified:**
- [backend/intelligence/__init__.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/intelligence/__init__.py)
- [backend/analyzer/scorer.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/scorer.py) (Phase 2 preflight cap consistency fix + `uncertainty_note` alignment)
- [backend/analyzer/models.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/models.py) (`include_reputation`, `ReputationStats`, enriched `ReputationStatus`)
- [backend/analyzer/explanations.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/explanations.py) (`explain_reputation`, updated `build_recommendations`)
- [backend/analyzer/__init__.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/__init__.py)
- [backend/main.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/main.py) (wired opt-in `lookup_url_reputation` + `explain_reputation`)
- [backend/tests/test_api.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/tests/test_api.py), [backend/tests/test_ml.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/tests/test_ml.py), [backend/tests/test_scorer_and_explanations.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/tests/test_scorer_and_explanations.py) (updated expected default status `"not_checked"` -> `"not_requested"` + added preflight regression test)

---

## 10. Tests Executed and Actual Results

1. **Full pytest suite (`backend\.venv\Scripts\python.exe -m pytest backend/tests -v`):**
   - **166 passed, 0 failed in 2.92s**
   - `test_api.py`: 6 passed
   - `test_config.py`: 5 passed
   - `test_detection_rules.py`: 27 passed
   - `test_ml.py`: 15 passed
   - `test_reputation.py`: 20 passed (all mocked via `httpx.MockTransport` — zero live VirusTotal calls)
   - `test_scorer_and_explanations.py`: 34 passed
   - `test_url_parser.py`: 59 passed
2. **Live Uvicorn (`127.0.0.1:8015`) verification (with `VIRUSTOTAL_API_KEY` unset):**
   - `https://www.wikipedia.org` (`include_reputation` omitted) -> HTTP `200`, `reputation.status="not_requested"`, `score=0`
   - `https://www.wikipedia.org` (`include_reputation=true`, no key) -> HTTP `200`, `reputation.status="not_configured"`, `score=0`
   - `http://paypal-login.security-check.example.com/verify-account` (`include_reputation=false`) -> HTTP `200`, `reputation.status="not_requested"`, `score=55`

---

## 11. Limitations

- **No live VirusTotal API key configured in the workspace:** All HTTP `200`/`404`/`429`/`401`/`5xx`/timeout behaviors were verified via `httpx.MockTransport`; live VirusTotal connectivity was not tested because no `VIRUSTOTAL_API_KEY` credential is present.
- **Public API tier restrictions:** VirusTotal's free tier (4 req/min, 500 req/day) is non-commercial only and cannot support high-traffic production workloads.
- **Read-only lookup coverage:** Newly created phishing URLs that have never been analyzed by VirusTotal return `not_found`, and this tool intentionally never submits them for scanning.
