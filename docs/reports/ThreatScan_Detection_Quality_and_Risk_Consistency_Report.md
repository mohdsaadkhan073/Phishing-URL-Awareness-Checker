# ThreatScan — Detection Quality, Risk Assessment & Prediction Consistency Report

**Project:** ThreatScan (Phishing URL Awareness Checker)  
**Scope:** Targeted detection audit, risk communication alignment, and end-to-end consistency improvement (non-roadmap improvement preserving Phases 0–5 and existing Phase 6/7/8 boundaries).

---

## 1. Purpose and Triggering Observations

User verification uncovered two concrete communication and consistency defects across the static URL analysis pipeline and UI presentation:

1. **Test A (`https://bad-c2.com`):**
   - Backend static score: `0/100` (`Low`), `0` deterministic findings, ML lexical score `14%` (`benign_like`), VirusTotal reputation `not_requested`.
   - Frontend previously rendered **"No significant warning signs detected."** paired with **"Prediction: Safe"** — misleadingly implying verified safety for an unverified domain whose name references non-phishing infrastructure (`bad-c2`).
2. **Test B (`http://paypal-secure-login-verify.xyz/account`):**
   - Backend static score: `55/100` (`High` / `High risk`), `4` deterministic findings (`POTENTIAL_BRAND_IMPERSONATION`, `UNUSUAL_TLD`, `INSECURE_HTTP_SCHEME`, `SUSPICIOUS_PATH_OR_QUERY`), ML `98.17%` (`phishing_like`, `+15`).
   - Frontend previously rendered **"Potentially risky URL."** and **"Prediction: Suspicious"**, contradicting the backend's authoritative `High` risk classification, while the brand-impersonation explanation hid the 3 stacked security lure tokens (`login`, `secure`, `verify`).

---

## 2. Pipeline Audit & Detection Improvements

Inspecting the full pipeline (`url_parser.py` → `rules.py` → `feature_extractor.py` → `phishing_classifier.py` → `scorer.py` → `explanations.py` → `cache_service.py` → React UI / PDF export) confirmed the following evidence-backed findings:

### A. Deterministic Rule Improvements ([rules.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/rules.py))

1. **Subdomain Compound Brand+Lure Detection (`_match_compound_brand_lure`):**
   - *Before:* Unhyphenated compound brand+lure matching (`paypalsecure.com`) ran only on the registered domain SLD, missing subdomain variants such as `http://paypalaccount.example.com/login` and `http://loginpaypal.example.com/verify` (previously scored `16/100 Low`).
   - *After:* Extracted `_match_compound_brand_lure(token, brand, lure_tokens)` and applied it consistently to both subdomain label tokens and SLD tokens, requiring exact brand prefix/suffix boundaries and a matching `security_lure_tokens` remainder (`http://paypalaccount.example.com/login` and `http://loginpaypal.example.com/verify` now score `41/100 Moderate` with `POTENTIAL_BRAND_IMPERSONATION`, `match_type: compound_lure`).
2. **Concatenated Security-Lure Hostnames (`rule_hostname_security_lure`):**
   - Added conservative two-lure splitting (`lure1 + lure2`, each `>= 4` chars in `security_lure_tokens`) so unlisted domains stacking unhyphenated lure words (e.g., `https://secureverify.example.net/portal`) are flagged without triggering on ordinary words (`checkout`, `accounts`).
3. **False-Positive Restraint on Multi-Word Subdomains:**
   - Evaluated `https://apple-picking.example.org/recipes`, which previously triggered `high` (`+25`) + borderline ML (`+6`) = `31/100 Moderate`. Refined subdomain exact-match severity so multi-token hyphenated subdomains lacking any hostname security lures or sensitive path keywords classify as `medium` (`+18`, `24/100 Low`), while standalone brand subdomains (`paypal.evil.com`) and lure-accompanied subdomains (`paypal-login.security-check.example.com/verify-account`) remain `high` (`+25`).
4. **Transparency for Co-Occurring Hostname Lures ([rules.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/rules.py), [explanations.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/explanations.py)):**
   - Retained single-finding suppression of `HOSTNAME_SECURITY_LURE` when `POTENTIAL_BRAND_IMPERSONATION` fires (preventing duplicate findings), while recording `matched_lure_tokens` in `POTENTIAL_BRAND_IMPERSONATION.evidence` and surfacing them in `ExplanationItem.what_was_detected`.

### B. Machine Learning & C2 Scope Assessment

- Inspected `backend/ml/feature_extractor.py` (`34` lexical features, schema `1.1.0`), `backend/ml/train_model.py`, and `backend/ml/model/model_metadata.json` (`HistGradientBoostingClassifier` + Platt calibration, cutoff `0.56`, held-out precision `0.8373`, recall `0.6978`, FPR `0.0544`, FNR `0.3022`, 2026 temporal PhishTank recall `0.6452`).
- Confirmed feature extraction parity, calibration validity, and strict domain-grouped evaluation. No model retraining or cutoff lowering was justified, as static phishing URL lexical models intentionally do not classify malware Command-and-Control (`C2`) infrastructure (such as `bad-c2.com`), nor was any string-matching added for `"c2"` or `"bad"`.

---

## 3. Authoritative Risk Assessment & Verdict Consistency

### Backend Schema & Scoring Alignment ([models.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/models.py), [scorer.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/scorer.py), [cache_service.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/database/cache_service.py))

Added optional backward-compatible authoritative fields `verdict_label` and `headline` to `RiskAssessment` populated by `_build_authoritative_verdict()`:

| Score Band | `risk_level` | `category_label` | `verdict_label` | `headline` |
|---|---|---|---|---|
| `0 – 24` (`0` static findings, ML not phishing-like) | `Low` | `Low apparent risk` | `Low Risk Signals — Unverified` | `No static warning indicators detected — legitimacy unverified.` |
| `0 – 24` (with findings or phishing-like ML) | `Low` | `Low apparent risk` | `Low Risk Signals — Unverified` | `Low static warning indicators detected — verify before trusting.` |
| `25 – 49` | `Moderate` | `Moderate risk` | `Moderate Risk` | `Moderate-risk warning indicators detected — verify before trusting.` |
| `50 – 74` | `High` | `High risk` | `High Risk` | `High-risk warning indicators detected — avoid sharing sensitive data.` |
| `75 – 100` | `Very High` | `Very high risk` | `Very High Risk` | `Very high-risk warning indicators detected — do not enter credentials.` |

- Updated `_build_overall_summary()` so `High`/`Very High` summaries explicitly match their risk tier and `Low`/zero-finding summaries state clearly that **legitimacy is not verified**.
- Incremented `analysis_engine_version` (`"1.3.0"`) inside `compute_config_fingerprint()` so stale pre-update SQLite cache entries automatically refresh on next analysis.

### Frontend & PDF Consistency ([statusLabels.js](file:///c:/Projects/Phishing-URL-Awareness-Checker/frontend/src/utils/statusLabels.js), [ResultSummaryCard.jsx](file:///c:/Projects/Phishing-URL-Awareness-Checker/frontend/src/components/ResultSummaryCard.jsx), [ResultsModal.jsx](file:///c:/Projects/Phishing-URL-Awareness-Checker/frontend/src/components/ResultsModal.jsx), [RiskAssessmentCard.jsx](file:///c:/Projects/Phishing-URL-Awareness-Checker/frontend/src/components/RiskAssessmentCard.jsx), [pdfReport.js](file:///c:/Projects/Phishing-URL-Awareness-Checker/frontend/src/utils/pdfReport.js))

- Removed all instances of `"Prediction: Safe"` and `"Potentially risky URL."`.
- `formatRiskPredictionLabel()` and `getOverallVerdictHeading()` now consume backend `verdict_label` and `headline` directly (with matching non-safety fallbacks for summary history items).
- Added explicit VirusTotal malicious-vendor banner surfacing in `ResultSummaryCard` and `ResultsModal` Overview whenever external opt-in lookup reports `stats.malicious > 0`.

---

## 4. Files Modified and Created

### Modified
- `backend/analyzer/rules.py`
- `backend/analyzer/models.py`
- `backend/analyzer/scorer.py`
- `backend/analyzer/explanations.py`
- `backend/database/cache_service.py`
- `backend/tests/test_detection_rules.py`
- `backend/tests/test_scorer_and_explanations.py`
- `frontend/src/utils/statusLabels.js`
- `frontend/src/components/ResultSummaryCard.jsx`
- `frontend/src/components/ResultsModal.jsx`
- `frontend/src/components/RiskAssessmentCard.jsx`
- `frontend/src/utils/pdfReport.js`
- `frontend/src/App.test.jsx`

### Created
- `docs/reports/ThreatScan_Detection_Quality_and_Risk_Consistency_Report.md`

---

## 5. Verification Results (Executed After Final Edits)

| Check | Command | Observed Result |
|---|---|---|
| **Backend Pytest Suite** | `.\backend\.venv\Scripts\python.exe -m pytest backend/tests -v` | **201 passed, 0 failed** |
| **Frontend Lint (`oxlint`)** | `npm run lint` (in `frontend/`) | **0 warnings, 0 errors** (25 files) |
| **Frontend Unit Tests (`vitest`)** | `npm test` (in `frontend/`) | **24 passed, 0 failed** |
| **Frontend Production Build** | `npm run build` (in `frontend/`) | **Built cleanly** (`dist/` generated in `2.43s`) |
| **Live Browser E2E (Playwright + Chrome)** | `threatscan_e2e_v2.py` against Uvicorn + Vite + SQLite | **`ALL_V2_E2E_PASSED`**: verified `https://www.wikipedia.org`, `https://bad-c2.com` (`Low Risk Signals — Unverified`, never `Safe`), `http://paypal-secure-login-verify.xyz/account` (`55/100 High Risk`), SQLite 120s cache hit + persistence across backend restart, privacy redaction (`alice:***@example.com`, `token=REDACTED`), PDF `%PDF-1.4` download (`Low Risk Signals - Unverified`), mobile viewport (`375x812`), and zero storage/console leaks. |

### Key Before vs. After Outcomes

| Test Case | Before | After |
|---|---|---|
| `https://bad-c2.com` | `0/100`, `"Prediction: Safe"`, `"No significant warning signs detected."` | `0/100`, `"Low Risk Signals — Unverified"`, `"No static warning indicators detected — legitimacy unverified."` |
| `http://paypal-secure-login-verify.xyz/account` | `55/100`, `"Potentially risky URL."`, `"Prediction: Suspicious"`, lure tokens hidden | `55/100`, `"High Risk"`, `"High-risk warning indicators detected — avoid sharing sensitive data."`, explanation lists `login, secure, verify` |
| `http://paypalaccount.example.com/login` | `16/100 Low` (compound subdomain brand missed) | `41/100 Moderate` (`POTENTIAL_BRAND_IMPERSONATION`, `compound_lure`) |
| `https://apple-picking.example.org/recipes` | `31/100 Moderate` (escalated to `high` brand severity) | `24/100 Low` (`medium` contextual brand warning) |

---

## 6. Known Limitations & Future Enhancements

- **Non-Phishing Infrastructure (e.g., C2, Malware Hosting):** Static lexical URL analysis cannot identify arbitrary unregistered/newly registered malicious or Command-and-Control domains (`https://bad-c2.com`) when their URL text resembles ordinary two-word domains and external reputation lookup is off or returns no report. Supporting domain-age (WHOIS/RDAP), passive threat feeds, or C2-specific telemetry remains an explicitly out-of-scope future enhancement.
- **English-Centric Keywords & Reference Lists:** Curated brand and lure wordlists do not cover every global brand, branded URL shortener, or non-English lure phrasing.
- **Offline ML Uncertainty:** The advisory `HistGradientBoostingClassifier` retains its measured `~5.4%` false-positive rate and `~30.2%` false-negative rate on unseen evaluation domains (`64.52%` recall on the temporal 2026 PhishTank slice) and never proves safety when predicting `benign_like`.
