# Phase 1.1 — Detection Engine Audit, Data-Driven Rules & ML Feasibility Report

**Status Summary:**
- **Implemented and tested:** Hardcoded-data audit, externalized validated JSON configuration architecture (`config.py` + `data/*.json`), brand-agnostic `HOSTNAME_SECURITY_LURE` rule, cross-domain query URL detection across arbitrary parameter names with same-domain SSO false-positive reduction, cleanup of dead homoglyph mapping, and 97 passing pytest tests + live Uvicorn verification.
- **Investigated but not implemented:** Hybrid deterministic + ML inference architecture (`backend/ml/`), lexical feature extractor implementation (`feature_extractor.py`), and Random Forest / baseline model comparison.
- **Blocked by missing datasets or resources:** Real ML model training and evaluation cannot proceed because no labelled phishing + benign URL dataset exists locally in the workspace, DNSentinel's `SRS.pdf` / training artifacts are not present in this repository, `scikit-learn` / `numpy` / `pandas` are not installed in `backend/.venv`, and external dataset downloads require explicit user authorization.

---

## 1. Existing Hardcoded-Data Audit

Before refactoring, all constants and lookup sets in [rules.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/rules.py) were audited:

| Component | Classification | Dependent Rule(s) | Unknown Input Behavior | False Positives / False Negatives | Generalization Action |
|---|---|---|---|---|---|
| `DEFAULT_BRAND_REFERENCES` (16 brands) | Manually maintained reference dataset | `rule_brand_impersonation` | Unlisted brands (`stripe`, `acme`, regional banks) return `[]` | **FP:** Unlisted official ccTLDs (e.g., `paypal.co.uk`) if combined with subdomains. **FN:** Any unlisted brand or non-ASCII lookalike brand. | Externalized to `brand_references.json` with metadata; supplemented by brand-agnostic `rule_hostname_security_lure`. |
| `DEFAULT_URL_SHORTENERS` (15 domains) | Manually maintained reference dataset | `rule_url_shortener` | Unlisted shorteners (`t.ly`, `aka.ms`) return `[]` | **FP:** Minimal if curated. **FN:** Branded or newer shorteners absent from the list. | Externalized to `url_shorteners.json`. Statically detecting shorteners without HTTP redirects inherently requires a maintained domain list. |
| `DEFAULT_UNUSUAL_TLDS` (17 suffixes) | Manually maintained reference dataset | `rule_unusual_tld` | Unlisted TLDs return `[]` | **FP:** Legitimate sites on `.xyz`, `.top`, `.work`, `.zip`. **FN:** Phishing on `.com`, `.net`, `.org`, or newly abused TLDs. | Externalized to `unusual_tlds.json` with explicit limitation notice that TLD alone never proves phishing. |
| `SECURITY_LURE_TOKENS` (17) & `PATH_CONTEXT_KEYWORDS` (16) | Manually maintained keyword sets (overlapping) | `rule_brand_impersonation`, `rule_hostname_security_lure`, `rule_suspicious_path_or_query` | Unlisted terms (`oauth`, `kyc`, `invoice`, non-English lures) do not match | **FP:** Legitimate `/login`, `/account`, `/billing` paths (kept `low` severity). **FN:** Non-English lures or novel wording. | Consolidated into `suspicious_patterns.json`; kept path-only matches strictly `low` contextual reminders. |
| `REDIRECT_PARAM_NAMES` (12) | Manually maintained parameter list | `rule_suspicious_path_or_query` | Redirects under unlisted names (`?forward=...`, `?r=...`) were previously missed | **FP:** Same-domain SSO (`?redirect_uri=https://app.example.com/cb` on `auth.example.com`). **FN:** Open redirects on unlisted param keys. | Externalized to `suspicious_patterns.json` **and** supplemented by value-based cross-domain `http(s)://` / `//` detection across **all** query parameters. |
| `SENSITIVE_PARAM_NAMES` (10) | Manually maintained parameter list | `rule_suspicious_path_or_query` | Unlisted credential keys (`api_key`, `passcode`) are not matched by name | **FP:** Benign query flags named `pass` or `token` in non-auth contexts. **FN:** Obfuscated or non-English key names. | Externalized to `suspicious_patterns.json`; combined with base64-like and `%25` double-encoding structural checks. |
| `_normalize_homoglyphs()` (`0->o`, `1->l`, `3->e`, `5->s`, `@->a`, `vv->w`, `rn->m`) | Small substitution table + normalization heuristic | `rule_brand_impersonation` | Unlisted substitutions (`4->a`, `7->t`) fall back to Levenshtein distance | **Dead entry:** `@` cannot appear in RFC 1123 hostname tokens. `rn->m` can distort benign words (`modern`, `kernel`) if not guarded by official-domain and length checks. | Removed unreachable `@->a` mapping; retained targeted ASCII lookalike normalization paired with Levenshtein distance and length guards (`>= 5`). |
| Thresholds (`75`, `150`, `2`, `3`) & regexes | Configurable parameters & syntactic patterns | `rule_url_length`, `rule_excessive_subdomains`, `rule_suspicious_path_or_query` | Length/subdomain thresholds are inherently heuristic boundaries | Threshold sensitivity near boundary values (e.g., 75 vs 76 chars). | Retained in `AnalyzerConfig` dataclass with explicit defaults and test overrides. |

---

## 2. Algorithms Retained and Enhanced

- **Retained:**
  - RFC 3986 authority parsing, `ipaddress` IPv4/IPv6 validation, IDNA UTS-46 + RFC 1123 label validation, and offline `tldextract` PSL extraction in [url_parser.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/url_parser.py) (with `extract_registered_domain()` extracted as a shared helper).
  - Dynamic-programming Levenshtein edit distance (`_levenshtein_distance`) and `unicodedata.name()` mixed-script homograph inspection (`_extract_label_scripts`) in [rules.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/rules.py).
- **Enhanced:**
  - **Brand-agnostic hostname security-lure stacking (`rule_hostname_security_lure`):** Flags `>= 2` distinct security/account lure tokens inside the hostname (`HOSTNAME_SECURITY_LURE`, `medium`) when `POTENTIAL_BRAND_IMPERSONATION` did not fire, enabling detection on unknown brands without duplicating warnings on known brands. Single common service subdomains (`login.example.com`, `support.example.org`) do not trigger this rule.
  - **Cross-domain embedded URL detection (`_classify_redirect_target`):** Inspects *every* query parameter value for `http://`, `https://`, or `//` URLs, compares the target's registered domain (via offline `extract_registered_domain`) against the current URL's registered domain, escalates cross-domain targets to `medium`, and treats same-domain SSO targets (`auth.example.com` -> `app.example.com`) as `low` contextual cues.

---

## 3. Data Architecture Changes

Reference datasets were moved out of [rules.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/rules.py) into validated JSON files under `backend/analyzer/data/`:

- [brand_references.json](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/data/brand_references.json)
- [url_shorteners.json](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/data/url_shorteners.json)
- [unusual_tlds.json](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/data/unusual_tlds.json)
- [suspicious_patterns.json](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/data/suspicious_patterns.json)

A dedicated loader in [config.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/config.py) (`load_analyzer_config`, `get_default_config`, `ConfigurationError`) validates types and non-empty lists at load time. If any dataset is missing, unreadable, malformed JSON, or invalid schema, `ConfigurationError` is raised explicitly (no fabricated fallback data), and `POST /api/analyze` in [main.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/main.py) returns HTTP `503` transparently.

---

## 4. ML Feasibility Findings (Blocked by Missing Dataset)

### A. Reference Material Check
The referenced DNSentinel documents (`SRS.pdf` and DNSentinel `README.md`) are **not present** in `C:\Projects\Phishing-URL-Awareness-Checker`, and no training datasets, feature extractors, or trained models from that project exist here.

### B. Dataset Availability Blocker
An inspection of the entire workspace confirmed **zero** labelled phishing or benign URL datasets exist locally. Additionally:
- `backend/requirements.txt` contains no ML dependencies (`scikit-learn`, `numpy`, `pandas`, `joblib` are not installed in `backend/.venv`).
- `AGENTS.md` and `masterplan.md` classify ML model training as out of scope for the 2-hour MVP, and require explicit authorization before downloading external datasets or introducing new dependencies.
- Generating synthetic URLs to train a classifier would violate `AGENTS.md` Section 3 (no fabricated production data) and produce a meaningless model that overfits synthetic templates.

**Conclusion:** ML training and inference are **feasible as a future offline enhancement**, provided a properly licensed, deduplicated, full-URL dataset is supplied and approved—but **blocked right now** due to the missing dataset.

---

## 5. Candidate Dataset Requirements & Licensing Considerations (If Approved Later)

Before downloading or training on any external dataset, the following checks must be performed:

1. **Candidate Public Sources (requiring license & quality review prior to download):**
   - *Phishing URLs:* PhishTank (community feed; verify current API/dump access & terms), OpenPhish community feed (active URLs, small snapshot, high churn), URLhaus (abuse.ch, CC0 — note: skewed toward malware distribution rather than credential phishing).
   - *Benign URLs:* Tranco top-1M domain list (important limitation: Tranco provides **domains**, not full inner paths/query URLs; training full-URL phishing examples against homepage-only benign domains introduces severe **path/query bias** where any `/login?x=1` URL looks phishing-like!). Common Crawl URL samples or curated benign inner-page URLs are needed to avoid homepage-vs-deep-URL bias.
2. **Quality & Leakage Controls Needed:**
   - **Class balance:** Real-world base rates are heavily skewed toward benign URLs; training/evaluation must document class ratios and tune thresholds rather than reporting raw accuracy.
   - **Label freshness & dead-link drift:** Phishing URLs expire quickly; historical feeds (e.g., 2016–2020 Kaggle dumps) contain stale URL structures and biased shortener/TLD distributions.
   - **Domain-grouped deduplication:** Split train/validation/test sets by `registered_domain` (via `GroupShuffleSplit` / `StratifiedGroupKFold`), never randomly per URL, so multiple URLs on the same domain cannot leak across train and test splits.

---

## 6. Feature-Engineering Design (Investigated, Not Implemented)

If a suitable dataset is approved in a future phase, the lexical feature extractor (`backend/ml/feature_extractor.py`) should consume `URLAnalysisContext` from `url_parser.py` (reusing parsed components rather than re-parsing):

| Feature Group | Specific Features | Justification & Caveat |
|---|---|---|
| Length & structure | `url_length`, `hostname_length`, `path_length`, `query_length`, `subdomain_depth`, `path_depth`, `query_param_count` | Captures structural complexity; must be paired with benign deep URLs during training to avoid length/path bias. |
| Label statistics | `max_label_length`, `mean_label_length`, `sld_length` | Captures abnormally long deceptive labels or concatenated lures. |
| Character ratios & separators | `digit_ratio_host`, `digit_ratio_url`, `hyphen_count_host`, `dot_count_host`, `special_char_ratio_path` | Distinguishes numeric/hyphenated domains without relying on hardcoded brand strings. |
| Shannon entropy | `shannon_entropy(hostname_sld)`, `shannon_entropy(path)`, `shannon_entropy(query)` | Measures randomness (e.g., DGA-like domains or encoded tokens); computed in $O(L)$ using `collections.Counter` and `math.log2`. High entropy in CDN/UUID paths can cause FPs unless balanced with benign cloud URLs. |
| Domain & encoding flags | `is_ip_address`, `has_credentials`, `has_punycode`, `has_mixed_script`, `is_https`, `non_default_port` | Low-cost boolean/integer features directly from `URLAnalysisContext`. |
| Character n-grams (optional / evaluated carefully) | TF-IDF char 3–5 grams on hostname only (or path separately) | High-dimensional sparse n-grams improve recall on lexical patterns but increase model size and risk overfitting dataset-specific brands/TLDs unless regularized and tested under domain-grouped splits. |

**Excluded features:** Live HTTP status, redirect chains, TLS certificates, WHOIS/DNS lookups (forbidden by static-only security policy).

---

## 7. Model Selection & Evaluation Plan (Investigated, Not Implemented)

- **Primary candidate:** `RandomForestClassifier` (scikit-learn), matching the user's prior DNSentinel approach: handles non-linear feature interactions, runs offline on CPU in sub-millisecond to few-millisecond latency per URL, requires no feature scaling, and provides feature-importance interpretability (TreeInterpreter / SHAP / permutation importance).
- **Lightweight comparison baselines:** `LogisticRegression` (L2-regularized, calibrated probabilities, very small artifact) and `HistGradientBoostingClassifier` / `LightGBM` (if justified by benchmark gains).
- **Required evaluation metrics (under domain-grouped split):**
  - Precision, Recall, F1-score (macro and phishing-class)
  - Confusion matrix, False-Positive Rate (FPR), False-Negative Rate (FNR)
  - Calibration check (Brier score / reliability curve) before displaying any score as a calibrated likelihood.
- **Proposed hybrid integration (when feasible):**
  1. `url_parser.py` validates & parses once into `URLAnalysisContext`.
  2. `rules.py` produces deterministic, human-explainable findings.
  3. `backend/ml/phishing_classifier.py` loads a pre-trained serialized model artifact once at startup (never retrained per request, offline CPU inference only) and emits a separate `ml_assessment` advisory signal.
  4. Phase 2 scoring/explanation combines deterministic findings cleanly without treating ML output as proof of phishing or low ML score as proof of safety.

---

## 8. Investigation of Earlier Phase 1 Verification Failures

During Phase 0 and Phase 1 execution, three verification attempts exited with code `1` before succeeding on retries:

1. **Phase 0 `task-70` (exit code 1 — `httpx.ConnectTimeout`):** The script slept only `2` seconds after launching `uvicorn` in the sandboxed Windows venv. Cold-starting Python and importing FastAPI/Pydantic/tldextract exceeded 2 seconds, so the single `httpx.get` timed out. Re-running with a polling readiness loop succeeded (`HTTP 200`).
2. **Phase 1 `task-169` (exit code 1 — `httpcore.ConnectTimeout`):** The verification script polled `http://127.0.0.1:8000/api/health` for 30 iterations without checking `p.poll()` for early process termination, then failed on `POST /api/analyze` with `ConnectTimeout`.
3. **Phase 1 follow-up attempt (exit code 1 — PowerShell/Python `SyntaxError`, then `Errno 10048`):** After fixing an f-string backslash escaping error in the inline command, checking `p.poll()` revealed the true root cause of `task-169`:
   `ERROR: [Errno 10048] error while attempting to bind on address ('127.0.0.1', 8000): only one usage of each socket address (protocol/network address/port) is normally permitted`.
   Port `8000` was occupied at that moment in the environment, causing `uvicorn` to exit immediately. Switching the test port to `8011` (and `8012` in Phase 1.1) succeeded with HTTP `200` on all tested URLs. A read-only `netstat -ano` check during Phase 1.1 confirmed port `8000` is currently free.

---

## 9. False-Positive & False-Negative Analysis

- **False-positive improvements verified:**
  - Same-domain SSO redirects (`https://auth.example.com/login?redirect_uri=https://app.example.com/cb`) stay `low` contextual notices instead of triggering `medium` cross-domain warnings.
  - Single standard service subdomains (`https://login.example.com/auth`, `https://support.example.org/`) do not trigger `HOSTNAME_SECURITY_LURE`.
  - Official brand domains, brand words in paths, unrelated compound words (`pineapple-recipes`), `@` in paths/queries, and single-script IDNs (`münchen.de`) remain unflagged or `low` informational only.
- **False-negative reduction verified:**
  - Unknown brands using multi-lure deceptive hostnames (`http://acme-login.security-check.example.com/verify-account`) are now detected via `HOSTNAME_SECURITY_LURE` (`medium`).
  - Cross-domain embedded URLs under unlisted query parameter names (`?forward=https://external-target.test/login`) are now detected via `SUSPICIOUS_PATH_OR_QUERY` (`medium`).
- **Remaining false-negative gaps:**
  - Unlisted URL shorteners (`https://t.ly/unlisted-demo`), unlisted brands using a single typo with no lure terms, non-English phishing keywords, and visually clean newly registered phishing domains remain outside static rule coverage without external threat intelligence or a properly trained ML dataset.

---

## 10. Files Created and Modified

**Created:**
- [backend/analyzer/config.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/config.py)
- [backend/analyzer/data/brand_references.json](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/data/brand_references.json)
- [backend/analyzer/data/url_shorteners.json](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/data/url_shorteners.json)
- [backend/analyzer/data/unusual_tlds.json](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/data/unusual_tlds.json)
- [backend/analyzer/data/suspicious_patterns.json](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/data/suspicious_patterns.json)
- [backend/tests/test_config.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/tests/test_config.py)
- [docs/reports/Phase_1_1_Detection_Audit_and_ML_Feasibility_Report.md](file:///c:/Projects/Phishing-URL-Awareness-Checker/docs/reports/Phase_1_1_Detection_Audit_and_ML_Feasibility_Report.md)

**Modified:**
- [backend/analyzer/url_parser.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/url_parser.py) — added shared `extract_registered_domain()` helper.
- [backend/analyzer/rules.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/rules.py) — removed inline reference datasets in favor of `config.py`, added `rule_hostname_security_lure`, added generalized cross-domain query URL detection, and removed dead `@->a` mapping.
- [backend/analyzer/__init__.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/__init__.py) — exported `ConfigurationError`, `load_analyzer_config`, `get_default_config`, `extract_registered_domain`.
- [backend/main.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/main.py) — loads `get_default_config()` and returns HTTP `503` if configuration datasets are missing or invalid.
- [backend/tests/test_detection_rules.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/tests/test_detection_rules.py) — added 5 tests covering unknown brands with hostname lures, single service subdomains, duplicate prevention, unknown shorteners, and cross-domain vs. same-domain redirects.

---

## 11. Tests Executed and Actual Results

Executed after the final code edit:

1. **Full pytest regression suite (`backend\.venv\Scripts\python.exe -m pytest backend/tests -v`):**
   - **97 passed, 0 failed** in `2.42s` (`test_api.py`: 6 passed; `test_config.py`: 5 passed; `test_detection_rules.py`: 27 passed; `test_url_parser.py`: 59 passed).
2. **Live Uvicorn HTTP verification (`uvicorn backend.main:app --host 127.0.0.1 --port 8012`):**
   - `https://www.wikipedia.org` -> HTTP `200`, `[]`
   - `http://paypal-login.security-check.example.com/verify-account` -> HTTP `200`, `POTENTIAL_BRAND_IMPERSONATION (high)`, `EXCESSIVE_SUBDOMAINS (low)`, `INSECURE_HTTP_SCHEME (low)`, `SUSPICIOUS_PATH_OR_QUERY (low)`
   - `http://acme-login.security-check.example.com/verify-account` -> HTTP `200`, `HOSTNAME_SECURITY_LURE (medium)`, `EXCESSIVE_SUBDOMAINS (low)`, `INSECURE_HTTP_SCHEME (low)`, `SUSPICIOUS_PATH_OR_QUERY (low)`
   - `https://example.com/jump?forward=https://external.test/auth` -> HTTP `200`, `SUSPICIOUS_PATH_OR_QUERY (medium)`
   - `https://auth.example.com/login?redirect_uri=https://app.example.com/cb` -> HTTP `200`, `SUSPICIOUS_PATH_OR_QUERY (low)`

---

## 12. Remaining Limitations and Recommendations

- **Maintainable external lists remain heuristics:** URL shorteners, unusual TLDs, brand domains, and English security keywords are now maintainable without changing Python rule code, but they are still non-exhaustive starter sets.
- **ML path forward (requires authorization):** If you want to implement the hybrid ML layer before or after Phase 2, supply or authorize downloading a licensed, full-URL phishing + benign dataset (avoiding homepage-only benign bias) and approve adding `scikit-learn` / `joblib` to `backend/requirements.txt`.
- **Next step:** Phase 1.1 scope is complete. Ready for your review and explicit authorization before starting **Phase 2 — Risk Scoring and Explanation Engine** (or an approved ML dataset sub-phase).
