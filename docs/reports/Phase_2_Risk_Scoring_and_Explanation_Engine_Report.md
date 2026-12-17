# Phase 2 — Risk Scoring and Explanation Engine Report

## 1. Existing Architecture Inspected

Prior to implementing Phase 2, the existing codebase was inspected across:
- [models.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/models.py) (`AnalyzeRequest`, `ParsedURL`, `Finding`, `MLAssessment`, `ReputationStatus`, `AnalyzeResponse`)
- [rules.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/rules.py) (11 rule functions across 13 distinct `rule_id`s)
- [config.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/config.py) & [url_parser.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/url_parser.py)
- [phishing_classifier.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/ml/phishing_classifier.py) & [model_metadata.json](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/ml/model/model_metadata.json) (`HistGradientBoostingClassifier` + Platt calibration, threshold `0.56`, held-out precision `0.8373`, recall `0.6978`, FPR `0.0544`, FNR `0.3022`, 2026 PhishTank recall `0.6452`)
- [main.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/main.py) and all Phase 1 / 1.1 / 1.2 tests.

---

## 2. Scoring Methodology

Implemented in [scorer.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/scorer.py) (`compute_risk_assessment`, `ScoringConfig`):

1. **Deterministic Evidence Grouping (No Double-Counting):**
   Findings are mapped to correlation groups (`RULE_TO_GROUP`) with explicit group ceilings (`DEFAULT_GROUP_CAPS`):
   - `hostname_deception` (cap **30**): `POTENTIAL_BRAND_IMPERSONATION` (25 high / 18 med), `HOSTNAME_SECURITY_LURE` (15 med), `PUNYCODE_HOMOGRAPH_RISK` (25 high), `PUNYCODE_IDN` (6 low), `EXCESSIVE_SUBDOMAINS` (10 med / 7 low), `UNUSUAL_TLD` (5 low).
   - `host_identity_authority` (cap **35**): `IP_HOSTNAME` (25 high public / 15 med private), `AUTHORITY_USERINFO` (20 high), `URL_SHORTENER` (15 med).
   - `url_length_and_path` (cap **20**): `EXTREMELY_LONG_URL` (10 med), `UNUSUALLY_LONG_URL` (5 low), `SUSPICIOUS_PATH_OR_QUERY` (12 med / 5 low).
   - `transport_security` (cap **5**): `INSECURE_HTTP_SCHEME` (5 low).
   - `other` (cap **15**): fallback for future/unmapped rule IDs using `DEFAULT_FALLBACK_SEVERITY_WEIGHTS`.

2. **Exact Attribution:**
   Within each group, `applied_points = min(sum(raw_points), cap)`. Points are attributed greedily in descending raw-weight order so `sum(per_rule_points.values()) == deterministic_score`. For example, on `http://paypal-login.security-check.example.com/verify-account`, `POTENTIAL_BRAND_IMPERSONATION` (25) + `EXCESSIVE_SUBDOMAINS` (7) = 32 raw inside `hostname_deception`, capped at `30` (`25 + 5` attributed).

3. **Advisory ML Signal Contribution (`0` to `15` points):**
   - `unavailable` or `not_provided`: `+0`
   - `benign_like` (clear `< 0.46` or borderline `0.46 .. < 0.56`): **`+0`** (never subtracts from deterministic warnings)
   - `phishing_like_borderline` (`0.56 .. < 0.75`): **`+6`**
   - `phishing_like_elevated` (`0.75 .. < 0.90`): **`+11`**
   - `phishing_like_strong` (`>= 0.90`): **`+15`**

4. **Final Score:**
   `score = min(100, deterministic_score + ml_score_contribution)`.

---

## 3. Why This Scoring Approach Was Selected

- **Prevents correlated inflation:** Multiple rules describing one complex hostname (e.g., subdomains + brand wording + unusual TLD) cannot stack past `30` points on their own.
- **Respects ML calibration & error bounds:** Because the offline ML model has `5.44%` FPR and `30.22%` FNR on unseen domains, capping ML at `+15` prevents a borderline ML false positive (like `https://docs.python.org/3/library/urllib.parse.html` at `0.6039`) from pushing an ordinary site above `Low`, while `0` contribution for `benign_like` ensures ML never erases high-severity deterministic findings.
- **Full auditability:** Every response exposes `deterministic_score`, `ml_score_contribution`, `scoring_basis.groups`, `scoring_basis.ml_band`, and per-explanation `score_contribution`.

---

## 4. Category Thresholds and Rationale

Aligned with `masterplan.md` (FR-05), `phase-wise.md` (Section 2.2), and `AGENTS.md` (Section 8):

| Score Range | `risk_level` | `category_label` | Meaning |
|---|---|---|---|
| `0 – 24` | `Low` | `Low apparent risk` | Zero or minor/contextual indicators only. **Does not mean guaranteed safe.** |
| `25 – 49` | `Moderate` | `Moderate risk` | Multiple low/medium indicators or a single significant structural warning; verify domain before trusting. |
| `50 – 74` | `High` | `High risk` | Strong deterministic warning indicators (often corroborated by ML); avoid entering credentials. |
| `75 – 100` | `Very High` | `Very high risk` | Multiple independent high-severity indicators across distinct URL dimensions. |

---

## 5. How Deterministic Findings Contribute

Deterministic findings form the primary scoring backbone (`0–90+` points across the 4 independent groups). Plain HTTP alone scores `5` (`Low`), standard login paths alone score `5` (`Low`), private IP over HTTP with `/login` scores `25` (`Moderate`), and multi-factor impersonation/authority abuse reaches `High` or `Very High`.

---

## 6. How ML Assessment Contributes

`MLAssessment` remains an isolated advisory layer:
- If `status == "available"`, `phishing_like` predictions contribute `+6`, `+11`, or `+15` depending on calibrated likelihood band.
- If `status == "unavailable"` (missing/corrupt artifact) or `None` (`not_provided`), `ml_score_contribution` is `0` and deterministic scoring + explanations complete normally.

---

## 7. How Uncertainty Is Communicated

- `risk_assessment.uncertainty_note` explicitly states the heuristic score is not a phishing probability or safety guarantee, notes that external threat intelligence is not checked, and discloses the ML model's observed `~5.4%` FPR and `~30.2%` FNR on unseen evaluation domains.
- `ml_explanation` explicitly explains borderline scores, warns that `benign_like` misses roughly 30% of phishing URLs in evaluation, and distinguishes `"unavailable"` / `"not_provided"` from negative findings.
- `recommendations` never claim `"100% safe"` or advise users to open suspicious URLs.

---

## 8. Explanation Engine Architecture

Implemented in [explanations.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/explanations.py):

- **Modular Registry (`EXPLANATION_BUILDERS`):** Maps all 13 `rule_id`s to dedicated plain-language builders that read `finding.evidence` directly without inventing facts or organization identities.
- **Safe Unknown-Rule Fallback:** `_build_generic_explanation()` safely translates any unrecognized future `rule_id` using the finding's own fields.
- **Separate ML Explainer (`explain_ml_assessment`):** Handles `phishing_like` (borderline / elevated / strong), `benign_like` (clear / borderline), `unavailable`, and `not_provided`.
- **Contextual Recommendations (`build_recommendations`):** Generates up to 6 deduplicated, non-contradictory safe-browsing actions tailored to triggered rules and risk level.

---

## 9. API Response Changes

In [models.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/models.py) and [main.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/main.py), `AnalyzeResponse` retains all Phase 1/1.2 fields (`url`, `parsed_url`, `findings`, `total_findings`, `analysis_status`, `ml_assessment`, `reputation`, `disclaimer`) and adds:
- `risk_assessment` (`RiskAssessment`)
- `explanations` (`list[ExplanationItem]`)
- `ml_explanation` (`MLExplanation`)
- `recommendations` (`list[str]`)

### Representative Live API Responses (`uvicorn 127.0.0.1:8014`)

**1. Ordinary URL (`https://www.wikipedia.org`) — HTTP `200`:**
```json
{
  "url": "https://www.wikipedia.org",
  "total_findings": 0,
  "ml_assessment": {
    "status": "available",
    "prediction": "benign_like",
    "phishing_likelihood": 0.0268,
    "threshold": 0.56
  },
  "risk_assessment": {
    "score": 0,
    "max_score": 100,
    "risk_level": "Low",
    "category_label": "Low apparent risk",
    "deterministic_score": 0,
    "ml_score_contribution": 0,
    "ml_signal_status": "available"
  },
  "explanations": [],
  "ml_explanation": {
    "status": "available",
    "signal_band": "benign_like_clear",
    "summary": "The advisory machine-learning model did not find strong phishing-like lexical patterns (score: 3%)."
  },
  "recommendations": [
    "Verify the registered domain before entering sensitive information, and remember that static URL checks cannot guarantee a site is safe."
  ],
  "reputation": {
    "status": "not_checked"
  }
}
```

**2. Suspicious Synthetic URL (`http://paypal-login.security-check.example.com/verify-account`) — HTTP `200`:**
- `risk_assessment`: `score = 55`, `risk_level = "High"`, `category_label = "High risk"`, `deterministic_score = 40` (`hostname_deception`: 32 raw -> 30 capped; `url_length_and_path`: 5; `transport_security`: 5), `ml_score_contribution = 15` (`phishing_like_strong`, `0.9331`).
- `explanations`: 4 plain-language items whose `score_contribution` sums to `40` (`25 + 5 + 5 + 5`).
- `recommendations`: 6 targeted precautions (official bookmark navigation, no credentials over HTTP, redirect/domain verification, etc.).

---

## 10. Files Created and Modified

**Created:**
- [backend/analyzer/scorer.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/scorer.py)
- [backend/analyzer/explanations.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/explanations.py)
- [backend/tests/test_scorer_and_explanations.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/tests/test_scorer_and_explanations.py)
- [docs/reports/Phase_2_Risk_Scoring_and_Explanation_Engine_Report.md](file:///c:/Projects/Phishing-URL-Awareness-Checker/docs/reports/Phase_2_Risk_Scoring_and_Explanation_Engine_Report.md)

**Modified:**
- [backend/analyzer/models.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/models.py) — added `ScoringGroupContribution`, `ScoringBasis`, `RiskAssessment`, `ExplanationItem`, `MLExplanation`, and extended `AnalyzeResponse`.
- [backend/analyzer/__init__.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/__init__.py) — exported Phase 2 scoring and explanation symbols.
- [backend/main.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/main.py) — wired `compute_risk_assessment`, `build_explanations`, `explain_ml_assessment`, and `build_recommendations` into `POST /api/analyze`.

---

## 11. Tests Executed & 12. Actual Test Results

1. **Full pytest suite (`backend\.venv\Scripts\python.exe -m pytest backend/tests -v`):**
   - **146 passed, 0 failed in 2.77s**
   - `test_api.py`: 6 passed
   - `test_config.py`: 5 passed
   - `test_detection_rules.py`: 27 passed
   - `test_ml.py`: 15 passed
   - `test_scorer_and_explanations.py`: 34 passed
   - `test_url_parser.py`: 59 passed
2. **Live Uvicorn (`127.0.0.1:8014`) verification:**
   - `https://www.wikipedia.org` -> HTTP `200`, `score=0 (Low)`, `det=0`, `ml=0` (`benign_like_clear`)
   - `http://paypal-login.security-check.example.com/verify-account` -> HTTP `200`, `score=55 (High)`, `det=40`, `ml=15` (`phishing_like_strong`)
   - `http://acme-login.security-check.example.com/verify-account` -> HTTP `200`, `score=47 (Moderate)`, `det=32`, `ml=15` (`phishing_like_strong`)
   - `https://github.com/login` -> HTTP `200`, `score=5 (Low)`, `det=5`, `ml=0` (`benign_like_borderline`)
   - `https://docs.python.org/3/library/urllib.parse.html` -> HTTP `200`, `score=6 (Low)`, `det=0`, `ml=6` (`phishing_like_borderline`)
   - `http://192.168.1.1/login` -> HTTP `200`, `score=40 (Moderate)`, `det=25`, `ml=15` (`phishing_like_strong`)
   - `https://sub.service.gov.uk` -> HTTP `200`, `score=0 (Low)`, `det=0`, `ml=0` (`benign_like_clear`)

---

## 13. Limitations and Planned Improvements

- **Implemented in Phase 2:** Heuristic risk scoring with correlation-group caps, `Low`/`Moderate`/`High`/`Very High` thresholds, plain-language explanation registry, separate ML explanation across all states, contextual recommendations, and API integration.
- **Planned for later phases (not started):**
  - **Phase 3:** Optional VirusTotal external reputation integration (`reputation` currently remains `not_checked`).
  - **Phase 4:** React + Vite cybersecurity awareness dashboard consuming `POST /api/analyze`.
- **Known limitation:** Static heuristic weights and ML advisory bands cannot detect clean-looking phishing domains hosted on reputable infrastructure without external threat intelligence or live inspection.
