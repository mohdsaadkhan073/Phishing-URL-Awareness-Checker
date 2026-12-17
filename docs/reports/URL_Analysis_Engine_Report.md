# URL Analysis Engine Report (Phase 1)

## 1. Purpose of the URL Analysis Engine

The URL Analysis Engine forms the core static inspection layer of the **Phishing URL Awareness Checker**. Its purpose is to validate user-submitted URLs, safely decompose them into structured components, and detect common phishing warning signs without ever visiting, crawling, resolving via DNS, or executing the submitted destination.

It acts as an explainable security-awareness tool: it highlights structural and contextual indicators and explains why a user should exercise caution, without claiming guaranteed phishing detection or absolute website safety.

---

## 2. How URL Validation Works

Validation is implemented in [url_parser.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/url_parser.py) (`parse_and_validate_url` and helper validators) and [models.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/models.py) (`AnalyzeRequest`):

1. **Input Sanity & Size Limits:**
   - `AnalyzeRequest` caps incoming payload strings at `MAX_REQUEST_URL_CHARS = 8192` and rejects empty or whitespace-only inputs (`422 Unprocessable Entity`).
   - `_validate_basic_input` enforces `MAX_URL_LENGTH = 2048`, rejects control characters (`ord < 32` or `127`) and unencoded whitespace, and rejects malformed percent-encoding (`%(?![0-9A-Fa-f]{2})`) with `URLValidationError` (`400 Bad Request`).
2. **Strict Scheme & Authority Checks:**
   - `_validate_scheme_and_authority_prefix` requires an explicit `http://` or `https://` scheme. Unsupported schemes (`javascript:`, `file:`, `data:`, `ftp:`) and schemeless inputs are rejected without guessing or prepending `https://`.
   - Backslashes in the authority (`\`) and multiple `@` authority delimiters (`a@b@host`) are rejected explicitly to prevent parser/browser mismatch ambiguities.
3. **Host, Port, and IP Validation:**
   - `_parse_host_and_port` validates numeric ports (`1`–`65535`) and requires IPv6 literals to be properly bracketed (`[...]`).
   - `_validate_and_normalize_hostname` uses Python's `ipaddress.IPv4Address` and `ipaddress.IPv6Address` to validate IP literals (rejecting invalid dotted quads like `999.999.999.999`, octal leading-zero forms like `0177.0.0.1`, and IPv6 zone IDs).
   - Domain hostnames are validated against IDNA UTS-46 (`idna.encode(..., uts46=True)` and `idna.decode(...)`), RFC 1123 LDH label rules (`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`), hostname length (`<= 253`), and non-numeric top-level labels.

---

## 3. How Normalization Works

The engine separates the user's original input (`original_url`) from the normalized analysis representation (`normalized_url`):

- `original_url` preserves the exact submitted string for display.
- `normalized_url` lowercases the scheme and ASCII/IDNA-encoded hostname, omits default ports (`80` for HTTP, `443` for HTTPS), ensures an empty path defaults to `/`, and masks any embedded password in authority `userinfo` (`user:***@host`) so credentials are not duplicated in normalized output.
- Query parameters are parsed via `urllib.parse.parse_qsl(..., keep_blank_values=True)`. Only `query_parameter_names` are exposed in the API's `ParsedURL` response object; raw parameter values stay internal inside `URLAnalysisContext`.

---

## 4. How Registered-Domain Extraction Works

Registered-domain and public-suffix extraction uses `tldextract==5.4.0` configured strictly offline in [url_parser.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/url_parser.py):

```python
_TLD_EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=(),
    cache_dir=None,
    fallback_to_snapshot=True,
    include_psl_private_domains=False,
)
```

- **Why this configuration:** `suffix_list_urls=()` prevents runtime HTTP downloads, `cache_dir=None` eliminates external cache dependencies, and `fallback_to_snapshot=True` reads from the `.tld_set_snapshot` file bundled with `tldextract`.
- **Public vs. private suffixes:** `include_psl_private_domains=False` is selected so multi-tenant hosting domains (such as `blogspot.com` or `herokuapp.com`) keep the platform apex as `registered_domain` and user-controlled prefixes in `subdomain`.
- **Special cases:** Multi-level public suffixes (e.g., `sub.service.gov.uk` -> `registered_domain="service.gov.uk"`, `subdomain="sub"`) are resolved accurately. For IP literals and single-label hosts (e.g., `localhost`), `registered_domain`, `public_suffix`, and `subdomain` remain `None` rather than being fabricated.

---

## 5. How Each Detection Rule Works

All 10 rules live in [rules.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/analyzer/rules.py) and run deterministically via `run_detection_rules(ctx, config)`:

| Rule ID | Function | Logic & Trigger Condition |
|---|---|---|
| `IP_HOSTNAME` | `rule_ip_hostname` | Checks `parsed.is_ip_address` (validated via `ipaddress`). Distinguishes private/local IPs (`medium`) from public IP literals (`high`). |
| `UNUSUALLY_LONG_URL` / `EXTREMELY_LONG_URL` | `rule_url_length` | Compares `parsed.url_length` against configurable thresholds (`> 75` low, `> 150` medium). Emits at most one length finding. |
| `AUTHORITY_USERINFO` | `rule_authority_userinfo` | Triggers (`high`) only when `parsed.has_credentials` is `True` (`@` in authority). Ignores `@` and `%40` in paths or query parameters. |
| `EXCESSIVE_SUBDOMAINS` | `rule_excessive_subdomains` | Counts non-`www` labels in `parsed.subdomain` (`>= 2` low, `>= 3` medium). Never counts raw dots across the full URL. |
| `PUNYCODE_IDN` / `PUNYCODE_HOMOGRAPH_RISK` | `rule_punycode_idn` | Detects `xn--` A-labels. Uses `unicodedata.name()` script inspection to separate single-script IDNs (`low`) from mixed Latin + non-Latin homograph labels (`high`). |
| `POTENTIAL_BRAND_IMPERSONATION` | `rule_brand_impersonation` | Inspects **only** hostname tokens (never path/query), skips official domains in `DEFAULT_BRAND_REFERENCES`, checks subdomain tokens, compound SLDs, and homoglyph/Levenshtein lookalikes (for brand names `>= 5` chars). Emits at most one conservative finding. |
| `INSECURE_HTTP_SCHEME` | `rule_http_protocol` | Flags `scheme == "http"` as `low` severity; explicitly clarifies HTTP alone is not proof of phishing. |
| `URL_SHORTENER` | `rule_url_shortener` | Matches `parsed.registered_domain` against `DEFAULT_URL_SHORTENERS` (`medium`); never follows redirects. |
| `UNUSUAL_TLD` | `rule_unusual_tld` | Matches `parsed.public_suffix` against `DEFAULT_UNUSUAL_TLDS` (`low`), noting unusual extensions alone do not prove malice. |
| `SUSPICIOUS_PATH_OR_QUERY` | `rule_suspicious_path_or_query` | Inspects path tokens and query parameters contextually: ordinary login/local redirect cues yield `low`; external redirect targets, sensitive query param names (`password`, `otp`, etc.), or opaque/double-encoded query values yield `medium`. |

---

## 6. Algorithms and Libraries Used

- **RFC 3986 Authority & `urllib.parse` Splitting:** Explicit authority delimiter validation + `urlsplit`, `urlunsplit`, `parse_qsl`.
- **IP Validation:** Python standard library `ipaddress` (`IPv4Address`, `IPv6Address`).
- **IDNA / Punycode & Script Analysis:** `idna==3.22` (UTS-46) and Python `unicodedata` for script-mixing homograph checks.
- **Public Suffix Extraction:** `tldextract==5.4.0` using its offline bundled PSL snapshot.
- **Typosquatting / Brand Similarity:** Dynamic-programming **Levenshtein edit distance** (`_levenshtein_distance`) combined with ASCII lookalike normalization (`_normalize_homoglyphs`: `0->o`, `1->l`, `3->e`, `5->s`, `vv->w`, `rn->m`).
- **API & Validation:** `fastapi==0.162.5`, `pydantic==2.14.4`.

---

## 7. How Findings Are Generated

Each rule receives `(ctx: URLAnalysisContext, config: AnalyzerConfig)` and returns `list[Finding]`. Every `Finding` contains `rule_id`, `title`, `category`, `severity` (`info` / `low` / `medium` / `high`), `description`, `recommendation`, and optional non-sensitive `evidence`. Rules do not mutate `ctx`, and correlated checks (URL length tiers, brand impersonation candidates, path/query patterns) emit at most one consolidated finding per category to avoid duplicate warnings.

---

## 8. How the API Processes a Request

In [main.py](file:///c:/Projects/Phishing-URL-Awareness-Checker/backend/main.py):

1. `POST /api/analyze` validates the JSON body via `AnalyzeRequest`.
2. `parse_and_validate_url(payload.url)` validates and parses the URL into `URLAnalysisContext`; validation errors return HTTP `400` with a safe `detail` message.
3. `run_detection_rules(context)` runs all static rules and returns `list[Finding]`.
4. `AnalyzeResponse` returns `url`, `parsed_url`, `findings`, `total_findings`, `analysis_status="completed"`, `reputation={"status": "not_checked", ...}`, and a clear `disclaimer`.
5. A global exception handler catches unexpected failures and returns HTTP `500` without exposing stack traces or submitted URLs.

---

## 9. How to Run the Tests

From the repository root (`C:\Projects\Phishing-URL-Awareness-Checker`):

```powershell
.\backend\.venv\Scripts\python.exe -m pytest backend/tests -v
```

Individual test modules:

```powershell
.\backend\.venv\Scripts\python.exe -m pytest backend/tests/test_url_parser.py -v
.\backend\.venv\Scripts\python.exe -m pytest backend/tests/test_detection_rules.py -v
.\backend\.venv\Scripts\python.exe -m pytest backend/tests/test_api.py -v
```

---

## 10. Actual Test Results

Executed after the final Phase 1 edits:

- **Full pytest suite (`backend/tests`):** **87 passed, 0 failed** in `0.85s`
  - `test_url_parser.py`: 59 passed
  - `test_detection_rules.py`: 22 passed
  - `test_api.py`: 6 passed
- **Live Uvicorn HTTP verification (`uvicorn backend.main:app --host 127.0.0.1 --port 8011`):**
  - `https://www.wikipedia.org` -> HTTP `200`, `total_findings: 0` (`registered_domain: "wikipedia.org"`, `subdomain: "www"`).
  - `http://paypal-login.security-check.example.com/verify-account` -> HTTP `200`, `total_findings: 4` (`POTENTIAL_BRAND_IMPERSONATION` [high], `EXCESSIVE_SUBDOMAINS` [low], `INSECURE_HTTP_SCHEME` [low], `SUSPICIOUS_PATH_OR_QUERY` [low]).
  - `http://192.168.1.1/login` -> HTTP `200`, `total_findings: 3` (`IP_HOSTNAME` [medium, private IPv4], `INSECURE_HTTP_SCHEME` [low], `SUSPICIOUS_PATH_OR_QUERY` [low]).
  - `https://sub.service.gov.uk` -> HTTP `200`, `total_findings: 0` (`registered_domain: "service.gov.uk"`, `subdomain: "sub"`).
  - `https://example.com:8443/login?next=dashboard` -> HTTP `200`, `total_findings: 1` (`port: 8443`, `query_parameter_names: ["next"]`, `SUSPICIOUS_PATH_OR_QUERY` [low]).

---

## 11. Known Limitations

1. **Static-only heuristics:** The engine does not perform DNS checks, WHOIS/domain-age inspection, TLS certificate verification, or live page inspection, so newly registered phishing domains with clean-looking URLs may trigger zero warnings.
2. **Limited brand & shortener reference datasets:** `DEFAULT_BRAND_REFERENCES` contains 16 sample brands (and selected official domains, not every regional ccTLD) and `DEFAULT_URL_SHORTENERS` / `DEFAULT_UNUSUAL_TLDS` are curated starter lists.
3. **Bundled PSL snapshot:** `tldextract` relies on the offline `.tld_set_snapshot` shipped with `tldextract==5.4.0` and will not recognize newly delegated TLDs until the package is updated.
4. **No risk score or external reputation yet:** Phase 2 heuristic scoring/explanation aggregation and Phase 3 VirusTotal threat intelligence are intentionally excluded from Phase 1.

---

## 12. False-Positive Considerations

- Official brand domains and their subdomains (e.g., `accounts.google.com`, `login.microsoftonline.com`, `www.paypal.com`) are excluded from `POTENTIAL_BRAND_IMPERSONATION`.
- Brand names inside URL paths (e.g., `https://news.example.org/articles/2026/paypal-and-apple-security-update`) do not trigger brand impersonation.
- Tokenized matching and edit-distance length guards prevent unrelated words like `pineapple-recipes.example.org` or `applebees-menu.example.org` from matching `apple`.
- `@` and `%40` inside paths or query strings (`/a@b`, `/%40account`, `?email=support@example.com`) do not trigger `AUTHORITY_USERINFO`.
- Single-script internationalized domains (`münchen.de`) and standard login paths (`https://example.com:8443/login?next=dashboard`) produce only low-severity informational/contextual reminders rather than high-risk alerts.
