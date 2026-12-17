# ThreatScan — URL Parsing Edge Cases & Fragment Handling Report

**Project:** ThreatScan (Phishing URL Awareness Checker)  
**Scope:** Targeted investigation and fix for URL fragment delimiter handling (`#`), trailing-dot hostname normalization, single-label hostnames, and cache-key isolation. This is NOT a numbered roadmap phase and preserves Phases 0–5 and Phase 6/7/8 boundaries.

---

## 1. Original Issue

Testing two structurally related URLs produced a sharp score drop when a single `#` fragment delimiter was inserted:

- **Case A (`https://hello.secure.login.xyz`):** Risk score **`27 / 100`** (`Moderate`), `3` findings (`HOSTNAME_SECURITY_LURE`, `EXCESSIVE_SUBDOMAINS`, `UNUSUAL_TLD`).
- **Case B (`https://hello.secure.#login.xyz`):** Risk score **`0 / 100`** (`Low`), `0` findings.

Under RFC 3986, `#login.xyz` is a URL fragment rather than part of the hostname, so `hello.secure.` is the actual authority host. However, dropping from `27` to `0` silently masked both the trailing-dot anomaly immediately preceding `#` and the deceptive domain-like fragment immediately after `.`.

---

## 2. Reproduction Results (Before Fixes)

Running both URLs directly through `urlsplit`, `parse_and_validate_url`, `tldextract`, `rules.py`, `feature_extractor.py`, `OfflinePhishingClassifier`, and `POST /api/analyze` produced:

| Stage | Case A (`https://hello.secure.login.xyz`) | Case B (`https://hello.secure.#login.xyz`) |
|---|---|---|
| `urlsplit` | `netloc='hello.secure.login.xyz'`, `path=''`, `fragment=''` | `netloc='hello.secure.'`, `path=''`, `fragment='login.xyz'` |
| `raw_hostname` | `'hello.secure.login.xyz'` | `'hello.secure.'` |
| Normalized `hostname` | `'hello.secure.login.xyz'` | `'hello.secure'` (trailing dot silently dropped) |
| `tldextract` | `subdomain='hello.secure'`, `domain='login'`, `suffix='xyz'` | `subdomain=''`, `domain='hello'`, `suffix='secure'` (`.secure` is an ICANN gTLD) |
| Deterministic findings | `HOSTNAME_SECURITY_LURE`, `EXCESSIVE_SUBDOMAINS`, `UNUSUAL_TLD` | `[]` (`0` findings) |
| ML features (`schema 1.1.0`) | `hostname_length=22`, `subdomain_count=2`, `lure_token_count_host=2` | `hostname_length=12`, `subdomain_count=0`, `lure_token_count_host=0` |
| ML prediction / prob | `benign_like` (`0.4248`, `+0`) | `benign_like` (`0.2843`, `+0`) |
| Risk score & band | `27 / 100` (`Moderate`) | `0 / 100` (`Low`) |

---

## 3. Root Cause Analysis (With Code-Level Evidence)

### Confirmed Root Causes

1. **Silent Trailing-Dot Stripping Without Trace or Detection ([url_parser.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/url_parser.py), [rules.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/rules.py)):**
   - `_validate_and_normalize_hostname()` extracted `candidate_host = raw_host[:-1]` when `raw_host.endswith(".")` (`hello.secure.` → `hello.secure`, `example.com.` → `example.com`) without exposing `has_trailing_dot` on `ParsedURL` and with no rule inspecting `ctx.raw_hostname.endswith(".")` or the `scheme://host.#fragment` boundary where a trailing dot immediately precedes `#`.
2. **Valid `.secure` gTLD + Absent Fragment Context Inspection:**
   - Because `.secure` is an ICANN gTLD in the bundled Public Suffix List, `tldextract` parsed `hello.secure` into `domain='hello'`, `suffix='secure'`. Meanwhile `rules.py` lacked any fragment-inspection rule (`rule_fragment_context`), so domain-like/auth fragments (`#login.xyz`), embedded URLs (`#https://evil.test/login`), and `@` authority tricks (`#user@evil.test`) inside `#fragment` were ignored completely.
3. **Cache-Key Collision on Trailing-Dot & `.#` Variants ([cache_service.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/database/cache_service.py)):**
   - Discovered during verification: `_normalized_url_hash()` hashed `parsed.hostname` without `has_trailing_dot` or `dot_before_fragment`, causing `https://example.com/#` and `https://example.com.` to collide in SQLite within the 120s TTL (`https://example.com.` returned a cached `score=0`, `has_trailing_dot=False` response!).
4. **Silent Parsing of Trailing-Dot IPv4 Literals & Unflagged Single-Label Hostnames:**
   - `http://192.168.1.1.` previously stripped the trailing `.` and passed IPv4 validation, and non-`localhost` single-label hostnames (`https://example`) had `0` deterministic findings despite having no public suffix.

### Investigated & Confirmed Non-Issues (No Changes Required)

- **RFC 3986 Authority/Fragment Separation (`_validate_scheme_and_authority_prefix` & `urlsplit`):** Already stopped `raw_authority` strictly before `/`, `?`, and `#`, never leaking fragment characters into `parsed.hostname`.
- **ML Feature Extraction Parity ([feature_extractor.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/ml/feature_extractor.py)):** Already reads `parsed.hostname`, `parsed.subdomain`, `parsed.path`, and `ctx.raw_query`, completely excluding `#fragment`. Retraining or modifying thresholds was neither necessary nor justified.
- **Empty/Consecutive Labels (`https://.example.com`, `https://example..com`) & IDNA `。` Root Normalization (`https://hello。secure。#login.xyz`):** Already rejected with `URLValidationError`.

---

## 4. URL Parsing & Scoring Behaviour: Before vs. After

| Test URL | Before | After |
|---|---|---|
| `https://hello.secure.login.xyz` | `host=hello.secure.login.xyz`, `frag=None`, `27 Moderate` (`3` findings) | Unchanged: `host=hello.secure.login.xyz`, `frag=None`, `has_trailing_dot=False`, `27 Moderate` (`3` findings) |
| `https://hello.secure.#login.xyz` | `host=hello.secure`, `frag='login.xyz'`, **`0 Low` (`0` findings)** | `host=hello.secure`, `frag='login.xyz'`, `has_trailing_dot=True`, **`27 Moderate`** (`TRAILING_DOT_HOSTNAME` medium + `SUSPICIOUS_FRAGMENT_PATTERN` medium) |
| `https://example.com.` | `host=example.com`, `0 Low` (`0` findings) | `host=example.com`, `has_trailing_dot=True`, **`5 Low`** (`TRAILING_DOT_HOSTNAME` low; isolated cache key) |
| `https://example` | `host=example`, `reg=None`, `0` deterministic + ML `+6` | `host=example`, `reg=None`, **`SINGLE_LABEL_HOSTNAME` low (`+5` deterministic)** + ML `+6` = `11 Low` |
| `https://example.com/#login` | `host=example.com`, `frag='login'`, `0 Low` | `host=example.com`, `frag='login'`, **`5 Low`** (`SUSPICIOUS_FRAGMENT_PATTERN` low contextual notice) |
| `https://example.com/page#section` | `frag='section'`, `0 Low` | Unchanged: `frag='section'`, `0 Low` (`0` findings) |
| `https://example.com/#` | `frag=None`, `0 Low` | Unchanged: `frag=None`, `0 Low` (`0` findings) |
| `https://example.com/path##fragment` | `frag='#fragment'`, `0 Low` | Unchanged: `frag='#fragment'`, `0 Low` (`0` findings) |
| `https://example.com/?next=/login#section` | `query=['next']`, `frag='section'`, `5 Low` | Unchanged: `query=['next']`, `frag='section'`, `5 Low` (`SUSPICIOUS_PATH_OR_QUERY` low) |
| `http://192.168.1.1.` | Accepted as IPv4 `192.168.1.1` | Rejected (`URLValidationError: Malformed IPv4 address: trailing dot is not permitted.`) |
| `https://example..com` / `https://.example.com` | Rejected (`URLValidationError`) | Rejected (`URLValidationError: Malformed hostname: empty domain label.`) |

---

## 5. Fixes Implemented

1. **[models.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/models.py) & [url_parser.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/url_parser.py):**
   - Added `has_trailing_dot: bool = False` on `ParsedURL`, propagated from `_validate_and_normalize_hostname()`.
   - Explicitly rejected trailing dots on numeric IPv4 literals (`http://192.168.1.1.`).
2. **[rules.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/rules.py):**
   - Added `rule_trailing_dot_hostname` (`TRAILING_DOT_HOSTNAME`): `medium` (`+15`) when `scheme://host.#fragment` lacks a `/` separator before `#`; `low` (`+5`) for ordinary trailing root dots.
   - Added `rule_single_label_hostname` (`SINGLE_LABEL_HOSTNAME`): `low` (`+5`) for non-IP, non-`localhost` single-label hostnames.
   - Added `rule_fragment_context` (`SUSPICIOUS_FRAGMENT_PATTERN`): inspects `parsed.fragment` separately (never feeding fragments into hostname rules); leaves ordinary anchors/routes (`#section`, `#`, `##fragment`) unflagged (`[]`), marks account-wording-only fragments (`#login`) as contextual `low` (`+5`), and marks domain-like/embedded-URL/`@`-host fragments (`#login.xyz`, `#https://evil.test/login`, `#user@evil.test`) as `medium` (`+12`).
3. **[scorer.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/scorer.py) & [explanations.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/explanations.py):**
   - Mapped `TRAILING_DOT_HOSTNAME` and `SINGLE_LABEL_HOSTNAME` to `hostname_deception`, and `SUSPICIOUS_FRAGMENT_PATTERN` to `url_length_and_path`, with plain-language `EXPLANATION_BUILDERS` explaining that browsers connect to the host before `#`, not the fragment.
4. **[cache_service.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/database/cache_service.py):**
   - Added `has_trailing_dot` and `dot_before_fragment` to `_normalized_url_hash()` and updated `analysis_engine_version` to `"1.3.1"`.
5. **[ParsedUrlSummary.jsx](file:///c:/Projects/Phishing-URL-Awareness-Checker/frontend/src/components/ParsedUrlSummary.jsx):**
   - Rendered `Fragment` explicitly and noted `(normalized from trailing dot)` on `Hostname` when `has_trailing_dot` is `true`.

---

## 6. Files Modified and Created

### Modified
- [backend/analyzer/models.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/models.py)
- [backend/analyzer/url_parser.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/url_parser.py)
- [backend/analyzer/rules.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/rules.py)
- [backend/analyzer/scorer.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/scorer.py)
- [backend/analyzer/explanations.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/explanations.py)
- [backend/database/cache_service.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/database/cache_service.py)
- [frontend/src/components/ParsedUrlSummary.jsx](file:///c:/Projects/Phishing-URL-Awareness-Checker/frontend/src/components/ParsedUrlSummary.jsx)
- [backend/tests/test_url_parser.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/tests/test_url_parser.py)
- [backend/tests/test_detection_rules.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/tests/test_detection_rules.py)
- [backend/tests/test_ml.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/tests/test_ml.py)
- [backend/tests/test_api.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/tests/test_api.py)
- [frontend/src/App.test.jsx](file:///c:/Projects/Phishing-URL-Awareness-Checker/frontend/src/App.test.jsx)

### Created
- [docs/reports/ThreatScan_URL_Parsing_and_Fragment_Handling_Report.md](file:///c:/Projects/Phishing-URL-Awareness-Checker/docs/reports/ThreatScan_URL_Parsing_and_Fragment_Handling_Report.md)

---

## 7. Regression Tests Added

- [test_url_parser.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/tests/test_url_parser.py): `TestFragmentAndTrailingDotEdgeCases` covering Case A, Case B, `#login`, `#section`, `?next=/login#section`, `#`, `##fragment`, `example.com.`, `example`, plus rejections (`192.168.1.1.`, `#bad space`, `#bad%ZZ`, `hello。secure。#login.xyz`).
- [test_detection_rules.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/tests/test_detection_rules.py): `test_fragment_boundary_and_trailing_dot_detection_rules` verifying Case A (`3` rules), Case B (`TRAILING_DOT_HOSTNAME` + `SUSPICIOUS_FRAGMENT_PATTERN`, zero hostname pollution from `.xyz`), `example.com.`, `example`, benign `#section`/`#`/`##fragment`, and contextual `#login`.
- [test_ml.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/tests/test_ml.py): `test_ml_features_isolate_fragment_from_hostname_metrics` verifying feature extraction parity on Case A vs. Case B.
- [test_api.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/tests/test_api.py): `test_api_fragment_and_trailing_dot_consistency_and_cache_separation` verifying `/api/analyze` outputs and cache separation between `https://example.com/#` and `https://example.com.`.
- [App.test.jsx](file:///c:/Projects/Phishing-URL-Awareness-Checker/frontend/src/App.test.jsx): unit test confirming `ParsedUrlSummary` displays `#login.xyz` and trailing-dot normalization metadata.

---

## 8. Actual Test Results (After Final Edits)

| Suite / Command | Result |
|---|---|
| `.\backend\.venv\Scripts\python.exe -m pytest backend/tests -v` | **219 passed, 0 failed** (18.73s) |
| `npm run lint` (in `frontend/`, `oxlint`) | **0 warnings, 0 errors** (25 files) |
| `npm test` (in `frontend/`, `vitest run`) | **25 passed, 0 failed** |
| `npm run build` (in `frontend/`, `vite build`) | **Built cleanly** (3.87s) |

*(Note: Live Playwright browser E2E was not re-run after this targeted parser/frontend summary edit because Vite production build and Vitest unit tests passed cleanly; E2E can be re-run if desired before continuing.)*

---

## 9. Remaining Limitations

- Static analysis inspects URL structure only and does not resolve DNS or inspect live client-side JavaScript that might dynamically process a `#fragment` (for example, hash-based open redirects handled purely in browser scripts).
- Single-label internal hostnames (`https://intranet`) receive a `low` informational notice (`SINGLE_LABEL_HOSTNAME`), which does not distinguish authorized enterprise intranet hosts from typos without local network context.
- Curated reference lists (`security_lure_tokens`, `path_context_keywords`, `unusual_tlds`, `brand_references`) remain English-centric for fragment and hostname keyword checks.
