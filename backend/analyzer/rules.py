"""Generalized, modular static detection rules for URL awareness analysis.

Reference datasets and thresholds are loaded externally via `backend.analyzer.config`
so algorithms remain decoupled from maintainable reference lists. Each rule accepts a
read-only `URLAnalysisContext` and `AnalyzerConfig` and never visits submitted URLs or
performs DNS lookups.
"""

from __future__ import annotations

import re
from typing import Callable
import unicodedata
from urllib.parse import urlsplit

from .config import AnalyzerConfig, get_default_config
from .models import Finding
from .url_parser import URLAnalysisContext, extract_registered_domain

_TOKEN_SPLIT_RE = re.compile(r"[.\-_]+")
_EXPLICIT_URL_PREFIX_RE = re.compile(r"^(?:https?://|//)", re.IGNORECASE)
_DOMAIN_LIKE_VALUE_RE = re.compile(
    r"^[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+(?:/.*)?$"
)
_BASE64_LIKE_RE = re.compile(r"^[A-Za-z0-9+/_-]{40,}={0,2}$")
_TRAILING_DOT_BEFORE_FRAGMENT_RE = re.compile(r"^https?://[^/?#]+\.#", re.IGNORECASE)
_FRAGMENT_DOMAIN_TOKEN_RE = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", re.IGNORECASE)
_FRAGMENT_AT_HOST_RE = re.compile(r"@([a-z0-9-]+(?:\.[a-z0-9-]+)+)", re.IGNORECASE)

RuleFunc = Callable[[URLAnalysisContext, AnalyzerConfig], list[Finding]]


def _levenshtein_distance(source: str, target: str) -> int:
    """Compute classic Levenshtein edit distance between two strings."""
    if source == target:
        return 0
    if not source:
        return len(target)
    if not target:
        return len(source)

    previous_row = list(range(len(target) + 1))
    for i, s_char in enumerate(source, start=1):
        current_row = [i]
        for j, t_char in enumerate(target, start=1):
            insert_cost = current_row[j - 1] + 1
            delete_cost = previous_row[j] + 1
            replace_cost = previous_row[j - 1] + (0 if s_char == t_char else 1)
            current_row.append(min(insert_cost, delete_cost, replace_cost))
        previous_row = current_row
    return previous_row[-1]


def _normalize_homoglyphs(token: str) -> str:
    """Normalize common ASCII lookalike character substitutions in hostname tokens."""
    normalized = token.lower()
    normalized = normalized.replace("vv", "w").replace("rn", "m")
    translation = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s"})
    return normalized.translate(translation)


def _extract_label_scripts(label: str) -> set[str]:
    """Identify distinct alphabetic Unicode script families present in a label."""
    scripts: set[str] = set()
    for ch in label:
        if not ch.isalpha():
            continue
        name = unicodedata.name(ch, "")
        if not name:
            continue
        scripts.add(name.split(" ", 1)[0])
    return scripts


def _extract_hostname_tokens(ctx: URLAnalysisContext) -> tuple[str, list[str], list[str]]:
    """Return (registered_domain, subdomain_tokens, sld_tokens)."""
    parsed = ctx.parsed
    registered_domain = parsed.registered_domain or parsed.hostname
    if parsed.public_suffix and registered_domain.endswith(f".{parsed.public_suffix}"):
        sld = registered_domain[: -(len(parsed.public_suffix) + 1)]
    else:
        sld = registered_domain.split(".", 1)[0]

    subdomain_tokens = (
        [t for t in _TOKEN_SPLIT_RE.split(parsed.subdomain.lower()) if t]
        if parsed.subdomain
        else []
    )
    sld_tokens = [t for t in _TOKEN_SPLIT_RE.split(sld.lower()) if t]
    return registered_domain, subdomain_tokens, sld_tokens


def rule_ip_hostname(ctx: URLAnalysisContext, config: AnalyzerConfig) -> list[Finding]:
    """Detect IPv4 or IPv6 address literals used instead of a domain name."""
    parsed = ctx.parsed
    if not parsed.is_ip_address:
        return []

    ip_label = f"IPv{parsed.ip_version}" if parsed.ip_version else "IP"
    if ctx.is_private_ip:
        return [
            Finding(
                rule_id="IP_HOSTNAME",
                title=f"Private or local {ip_label} address used as hostname",
                category="domain_structure",
                severity="medium",
                description=(
                    f"The URL points directly to a private/local {ip_label} address "
                    f"({parsed.hostname}) rather than a conventional domain name. "
                    "While common for local development or internal routers, public services "
                    "normally use registered domains."
                ),
                recommendation=(
                    "Confirm that you intended to access a local or internal device before "
                    "entering credentials or sensitive data."
                ),
                evidence={"ip_version": parsed.ip_version, "is_private": True},
            )
        ]

    return [
        Finding(
            rule_id="IP_HOSTNAME",
            title=f"Public {ip_label} address used instead of a domain name",
            category="domain_structure",
            severity="high",
            description=(
                f"The URL uses a raw {ip_label} address ({parsed.hostname}) instead of a "
                "registered domain name, which obscures operator identity and is frequently "
                "seen in deceptive links."
            ),
            recommendation=(
                "Avoid entering passwords or payment information on raw IP-address URLs "
                "unless you have independently verified who operates the server."
            ),
            evidence={"ip_version": parsed.ip_version, "is_private": False},
        )
    ]


def rule_url_length(ctx: URLAnalysisContext, config: AnalyzerConfig) -> list[Finding]:
    """Detect unusually long or extremely long URLs using configurable thresholds."""
    length = ctx.parsed.url_length
    if length > config.extremely_long_threshold:
        return [
            Finding(
                rule_id="EXTREMELY_LONG_URL",
                title="Extremely long URL detected",
                category="url_structure",
                severity="medium",
                description=(
                    f"The submitted URL is {length} characters long (threshold: "
                    f">{config.extremely_long_threshold}). Very long URLs are sometimes used "
                    "to push the real domain out of view or carry opaque tracking/redirect data, "
                    "though legitimate cloud and marketing links can also be long."
                ),
                recommendation=(
                    "Inspect the domain portion at the start of the URL carefully rather than "
                    "relying on text near the end of the address bar."
                ),
                evidence={"url_length": length, "threshold": config.extremely_long_threshold},
            )
        ]

    if length > config.unusually_long_threshold:
        return [
            Finding(
                rule_id="UNUSUALLY_LONG_URL",
                title="Unusually long URL detected",
                category="url_structure",
                severity="low",
                description=(
                    f"The submitted URL is {length} characters long (threshold: "
                    f">{config.unusually_long_threshold}). Longer URLs can be completely "
                    "legitimate (for example due to query parameters), but warrant checking "
                    "the hostname carefully."
                ),
                recommendation="Verify the registered domain name before trusting the link.",
                evidence={"url_length": length, "threshold": config.unusually_long_threshold},
            )
        ]

    return []


def rule_authority_userinfo(
    ctx: URLAnalysisContext, config: AnalyzerConfig
) -> list[Finding]:
    """Detect '@' userinfo in the URL authority (distinct from '@' in paths or queries)."""
    if not ctx.parsed.has_credentials:
        return []

    return [
        Finding(
            rule_id="AUTHORITY_USERINFO",
            title="Embedded credentials or '@' symbol in URL authority",
            category="authority_structure",
            severity="high",
            description=(
                "The URL authority contains an '@' delimiter before the hostname. In HTTP/HTTPS "
                "URLs, text before '@' is treated as user information while the browser actually "
                f"connects to '{ctx.parsed.hostname}'. Attackers can place a trusted-looking "
                "name before '@' to mislead users about the real destination."
            ),
            recommendation=(
                "Do not follow links with '@' in the authority section; verify the actual "
                f"destination host ('{ctx.parsed.hostname}') independently."
            ),
            evidence={"destination_hostname": ctx.parsed.hostname},
        )
    ]


def rule_excessive_subdomains(
    ctx: URLAnalysisContext, config: AnalyzerConfig
) -> list[Finding]:
    """Count actual subdomain labels from registered-domain extraction."""
    parsed = ctx.parsed
    if parsed.is_ip_address or not parsed.subdomain:
        return []

    labels = [label for label in parsed.subdomain.split(".") if label]
    non_www_labels = [label for label in labels if label != "www"]
    effective_count = len(non_www_labels)

    if effective_count >= config.excessive_subdomain_threshold:
        return [
            Finding(
                rule_id="EXCESSIVE_SUBDOMAINS",
                title="Excessive subdomain levels detected",
                category="domain_structure",
                severity="medium",
                description=(
                    f"The hostname includes {effective_count} non-www subdomain levels "
                    f"('{parsed.subdomain}') under registered domain "
                    f"'{parsed.registered_domain or parsed.hostname}'. Deep subdomain chains "
                    "can be legitimate for cloud infrastructure, but are also used to place "
                    "misleading names ahead of an unrelated domain."
                ),
                recommendation=(
                    f"Focus on the actual registered domain ('{parsed.registered_domain or parsed.hostname}'), "
                    "which identifies who controls the address."
                ),
                evidence={
                    "subdomain_count": effective_count,
                    "registered_domain": parsed.registered_domain,
                },
            )
        ]

    if effective_count >= config.multiple_subdomain_threshold:
        return [
            Finding(
                rule_id="EXCESSIVE_SUBDOMAINS",
                title="Multiple subdomains detected",
                category="domain_structure",
                severity="low",
                description=(
                    f"The hostname contains {effective_count} non-www subdomain levels "
                    f"('{parsed.subdomain}') under '{parsed.registered_domain or parsed.hostname}'. "
                    "Multiple subdomains are common in legitimate services, though attackers "
                    "sometimes use them to make deceptive URLs look familiar."
                ),
                recommendation=(
                    f"Verify that '{parsed.registered_domain or parsed.hostname}' is the "
                    "domain you expect before entering sensitive information."
                ),
                evidence={
                    "subdomain_count": effective_count,
                    "registered_domain": parsed.registered_domain,
                },
            )
        ]

    return []


def rule_punycode_idn(ctx: URLAnalysisContext, config: AnalyzerConfig) -> list[Finding]:
    """Detect punycode ('xn--') labels and potential mixed-script homographs."""
    parsed = ctx.parsed
    if parsed.is_ip_address or not parsed.ascii_hostname:
        return []

    ascii_labels = parsed.ascii_hostname.split(".")
    if not any(label.startswith("xn--") for label in ascii_labels):
        return []

    unicode_labels = (parsed.unicode_hostname or parsed.ascii_hostname).split(".")
    mixed_script_detected = False
    for u_label in unicode_labels:
        scripts = _extract_label_scripts(u_label)
        if "LATIN" in scripts and len(scripts) > 1:
            mixed_script_detected = True
            break

    if mixed_script_detected:
        return [
            Finding(
                rule_id="PUNYCODE_HOMOGRAPH_RISK",
                title="Internationalized punycode domain mixes character scripts",
                category="domain_deception",
                severity="high",
                description=(
                    f"The hostname uses punycode ('{parsed.ascii_hostname}') whose decoded "
                    f"Unicode representation ('{parsed.unicode_hostname}') mixes Latin and "
                    "non-Latin character scripts within the same label—a technique sometimes "
                    "used in visual lookalike (homograph) attacks."
                ),
                recommendation=(
                    "Inspect the ASCII punycode domain carefully and navigate to the expected "
                    "service via a trusted bookmark instead."
                ),
                evidence={
                    "ascii_hostname": parsed.ascii_hostname,
                    "unicode_hostname": parsed.unicode_hostname,
                    "mixed_scripts": True,
                },
            )
        ]

    return [
        Finding(
            rule_id="PUNYCODE_IDN",
            title="Internationalized punycode domain detected",
            category="domain_structure",
            severity="low",
            description=(
                f"The hostname contains a punycode-encoded label ('{parsed.ascii_hostname}', "
                f"decoded as '{parsed.unicode_hostname}'). Internationalized domain names are "
                "completely legitimate in many languages, though punycode can occasionally be "
                "used to mimic familiar ASCII domains."
            ),
            recommendation=(
                "Confirm that the decoded domain name matches the organization you intended "
                "to visit."
            ),
            evidence={
                "ascii_hostname": parsed.ascii_hostname,
                "unicode_hostname": parsed.unicode_hostname,
                "mixed_scripts": False,
            },
        )
    ]


def _match_brand_token(
    token: str, brand: str, allow_fuzzy: bool
) -> tuple[str, int] | None:
    """Compare a single hostname token against a brand name."""
    if not token or not brand:
        return None
    if token == brand:
        return ("exact", 0)

    if not allow_fuzzy:
        return None

    norm_token = _normalize_homoglyphs(token)
    if norm_token == brand:
        return ("homoglyph_substitution", 0)

    if len(brand) < 5 or len(token) < 4:
        return None

    max_dist = 1 if len(brand) <= 6 else 2
    raw_dist = _levenshtein_distance(token, brand)
    norm_dist = _levenshtein_distance(norm_token, brand)
    best_dist = min(raw_dist, norm_dist)
    if 0 < best_dist <= max_dist:
        return ("fuzzy_lookalike", best_dist)
    return None


def _match_compound_brand_lure(
    token: str, brand: str, lure_tokens: set[str]
) -> bool:
    """Match unhyphenated compound tokens combining a brand name with a security lure term."""
    if len(brand) < 3 or not token or token == brand:
        return False
    remainder: str | None = None
    if token.startswith(brand):
        remainder = token[len(brand) :]
    elif token.endswith(brand):
        remainder = token[: -len(brand)]
    else:
        return False
    if not remainder:
        return False
    if remainder in lure_tokens:
        return True
    return len(brand) >= 4 and len(remainder) >= 4 and any(lure in remainder for lure in lure_tokens)


def rule_brand_impersonation(
    ctx: URLAnalysisContext, config: AnalyzerConfig
) -> list[Finding]:
    """Conservatively detect potential brand impersonation in hostname components only."""
    if ctx.parsed.is_ip_address or not config.brand_references:
        return []

    registered_domain, subdomain_tokens, sld_tokens = _extract_hostname_tokens(ctx)
    sld = sld_tokens[0] if len(sld_tokens) == 1 else "".join(sld_tokens)
    matched_lure_tokens = sorted(
        {tok for tok in (subdomain_tokens + sld_tokens) if tok in config.security_lure_tokens}
    )
    has_lure_in_host = bool(matched_lure_tokens)

    path_lower = ctx.parsed.path.lower()
    path_tokens = [tok for tok in _TOKEN_SPLIT_RE.split(path_lower.strip("/")) if tok]
    has_lure_in_path = any(
        kw in path_tokens or (("-" in kw) and kw in path_lower)
        for kw in config.path_context_keywords
    )

    subdomain_label_token_counts: list[tuple[list[str], int]] = []
    if ctx.parsed.subdomain:
        for lbl in ctx.parsed.subdomain.split("."):
            if not lbl or lbl == "www":
                continue
            lbl_toks = [t for t in _TOKEN_SPLIT_RE.split(lbl.lower()) if t]
            subdomain_label_token_counts.append((lbl_toks, len(lbl_toks)))

    best_candidate: tuple[int, Finding] | None = None

    for brand, official_domains in config.brand_references.items():
        if registered_domain in official_domains:
            continue

        for lbl_toks, lbl_tok_count in subdomain_label_token_counts:
            for token in lbl_toks:
                match = _match_brand_token(token, brand, allow_fuzzy=True)
                if match:
                    match_type, distance = match
                    is_standalone_label = lbl_tok_count == 1
                    is_high = (
                        has_lure_in_host
                        or has_lure_in_path
                        or (match_type == "exact" and is_standalone_label)
                    )
                    severity = "high" if is_high else "medium"
                    priority = 3 if severity == "high" else 2
                    evidence: dict[str, object] = {
                        "matched_brand": brand,
                        "matched_token": token,
                        "location": "subdomain",
                        "match_type": match_type,
                        "edit_distance": distance,
                        "registered_domain": registered_domain,
                    }
                    if matched_lure_tokens:
                        evidence["matched_lure_tokens"] = matched_lure_tokens
                    finding = Finding(
                        rule_id="POTENTIAL_BRAND_IMPERSONATION",
                        title="Potential brand impersonation pattern in subdomain",
                        category="brand_impersonation",
                        severity=severity,
                        description=(
                            f"The subdomain contains '{token}', which resembles the brand '{brand}', "
                            f"while the actual registered domain is '{registered_domain}'. "
                            "Placing a recognizable brand name in a subdomain of an unrelated domain "
                            "is a common deceptive tactic."
                        ),
                        recommendation=(
                            f"Verify whether '{registered_domain}' is officially affiliated with "
                            f"'{brand}', or navigate directly to the brand's official website."
                        ),
                        evidence=evidence,
                    )
                    if best_candidate is None or priority > best_candidate[0]:
                        best_candidate = (priority, finding)
                elif _match_compound_brand_lure(token, brand, config.security_lure_tokens):
                    evidence = {
                        "matched_brand": brand,
                        "matched_token": token,
                        "location": "subdomain",
                        "match_type": "compound_lure",
                        "registered_domain": registered_domain,
                    }
                    if matched_lure_tokens:
                        evidence["matched_lure_tokens"] = matched_lure_tokens
                    finding = Finding(
                        rule_id="POTENTIAL_BRAND_IMPERSONATION",
                        title="Brand name combined with account/security wording in subdomain",
                        category="brand_impersonation",
                        severity="high",
                        description=(
                            f"The subdomain token '{token}' combines '{brand}' with account or "
                            f"security wording while the actual registered domain is '{registered_domain}'."
                        ),
                        recommendation=(
                            "Access account or login pages through an official website or trusted "
                            "bookmark rather than this domain."
                        ),
                        evidence=evidence,
                    )
                    if best_candidate is None or 3 > best_candidate[0]:
                        best_candidate = (3, finding)

        for token in sld_tokens:
            match = _match_brand_token(token, brand, allow_fuzzy=True)
            if match:
                match_type, distance = match
                is_compound_sld = len(sld_tokens) > 1
                if match_type in ("homoglyph_substitution", "fuzzy_lookalike") or is_compound_sld:
                    severity = (
                        "high"
                        if (match_type == "homoglyph_substitution" or has_lure_in_host)
                        else "medium"
                    )
                    priority = 3 if severity == "high" else 2
                    evidence = {
                        "matched_brand": brand,
                        "matched_token": token,
                        "location": "registered_domain",
                        "match_type": match_type,
                        "edit_distance": distance,
                        "registered_domain": registered_domain,
                    }
                    if matched_lure_tokens:
                        evidence["matched_lure_tokens"] = matched_lure_tokens
                    finding = Finding(
                        rule_id="POTENTIAL_BRAND_IMPERSONATION",
                        title="Potential lookalike or brand-related registered domain",
                        category="brand_impersonation",
                        severity=severity,
                        description=(
                            f"The registered domain '{registered_domain}' contains '{token}', "
                            f"which closely resembles '{brand}' ({match_type.replace('_', ' ')}), "
                            "and does not match the brand's known official domains in the local "
                            "reference list."
                        ),
                        recommendation=(
                            f"Check the spelling of '{registered_domain}' carefully and confirm "
                            "it through an official channel before signing in."
                        ),
                        evidence=evidence,
                    )
                    if best_candidate is None or priority > best_candidate[0]:
                        best_candidate = (priority, finding)

        if len(sld_tokens) == 1 and _match_compound_brand_lure(
            sld, brand, config.security_lure_tokens
        ):
            evidence = {
                "matched_brand": brand,
                "location": "registered_domain",
                "match_type": "compound_lure",
                "registered_domain": registered_domain,
            }
            if matched_lure_tokens:
                evidence["matched_lure_tokens"] = matched_lure_tokens
            finding = Finding(
                rule_id="POTENTIAL_BRAND_IMPERSONATION",
                title="Brand name combined with account/security wording in domain",
                category="brand_impersonation",
                severity="high",
                description=(
                    f"The registered domain '{registered_domain}' combines '{brand}' with "
                    "account or security-related wording while not matching known official "
                    "domains for that brand."
                ),
                recommendation=(
                    "Access account or login pages through an official website or trusted "
                    "bookmark rather than this domain."
                ),
                evidence=evidence,
            )
            if best_candidate is None or 3 > best_candidate[0]:
                best_candidate = (3, finding)

    return [best_candidate[1]] if best_candidate else []


def rule_hostname_security_lure(
    ctx: URLAnalysisContext, config: AnalyzerConfig
) -> list[Finding]:
    """Brand-agnostic detection of multiple security/authentication lure tokens stacked in hostname."""
    if ctx.parsed.is_ip_address or not config.security_lure_tokens:
        return []

    registered_domain, subdomain_tokens, sld_tokens = _extract_hostname_tokens(ctx)
    all_tokens = subdomain_tokens + sld_tokens
    lures_found: set[str] = {
        tok for tok in all_tokens if tok in config.security_lure_tokens
    }
    # Also detect concatenated two-lure tokens (e.g. 'secureverify', 'accountlogin').
    lure_candidates = [lure for lure in config.security_lure_tokens if len(lure) >= 4]
    for tok in all_tokens:
        if tok in config.security_lure_tokens or len(tok) < 8:
            continue
        for first in lure_candidates:
            if tok.startswith(first):
                rest = tok[len(first) :]
                if rest != first and rest in lure_candidates:
                    lures_found.add(first)
                    lures_found.add(rest)
                    break

    matched_lures = sorted(lures_found)
    if len(matched_lures) < config.hostname_lure_threshold:
        return []

    return [
        Finding(
            rule_id="HOSTNAME_SECURITY_LURE",
            title="Multiple security or account-lure terms in hostname",
            category="domain_deception",
            severity="medium",
            description=(
                f"The hostname stacks multiple security or account-related terms "
                f"({', '.join(matched_lures)}) around registered domain '{registered_domain}'. "
                "Even without matching a known brand list, stacking authentication and "
                "verification words inside a domain or subdomain can be used to create "
                "false urgency or mimic official portals."
            ),
            recommendation=(
                f"Confirm who operates '{registered_domain}' via an independent official "
                "source before entering credentials or personal details."
            ),
            evidence={
                "matched_lure_tokens": matched_lures,
                "registered_domain": registered_domain,
            },
        )
    ]


def rule_http_protocol(ctx: URLAnalysisContext, config: AnalyzerConfig) -> list[Finding]:
    """Flag non-HTTPS HTTP scheme as a low-severity transport warning."""
    if ctx.parsed.scheme != "http":
        return []

    return [
        Finding(
            rule_id="INSECURE_HTTP_SCHEME",
            title="Unencrypted HTTP connection",
            category="transport_security",
            severity="low",
            description=(
                "This URL uses plain HTTP instead of HTTPS. Data sent over HTTP is not "
                "encrypted in transit. Note that using HTTP does not by itself prove phishing, "
                "just as using HTTPS does not guarantee a website is legitimate."
            ),
            recommendation=(
                "Do not submit passwords, OTPs, or payment details over an unencrypted HTTP "
                "connection."
            ),
            evidence={"scheme": "http"},
        )
    ]


def rule_url_shortener(ctx: URLAnalysisContext, config: AnalyzerConfig) -> list[Finding]:
    """Detect known URL shortener domains using registered-domain matching."""
    parsed = ctx.parsed
    if parsed.is_ip_address or not parsed.registered_domain:
        return []

    if parsed.registered_domain not in config.url_shorteners:
        return []

    return [
        Finding(
            rule_id="URL_SHORTENER",
            title="URL shortener conceals final destination",
            category="destination_opacity",
            severity="medium",
            description=(
                f"The domain '{parsed.registered_domain}' is a known URL-shortening service. "
                "Shortened links hide the ultimate destination website until opened, and this "
                "tool does not follow redirects to resolve it."
            ),
            recommendation=(
                "Avoid opening shortened URLs from unexpected messages unless you trust the "
                "sender or inspect the target safely."
            ),
            evidence={"shortener_domain": parsed.registered_domain},
        )
    ]


def rule_unusual_tld(ctx: URLAnalysisContext, config: AnalyzerConfig) -> list[Finding]:
    """Flag configured unusual/high-scrutiny public suffixes conservatively."""
    parsed = ctx.parsed
    if parsed.is_ip_address or not parsed.public_suffix:
        return []

    suffix = parsed.public_suffix.lower()
    top_label = suffix.split(".")[-1]
    if suffix not in config.unusual_tlds and top_label not in config.unusual_tlds:
        return []

    return [
        Finding(
            rule_id="UNUSUAL_TLD",
            title="Uncommon top-level domain warrants extra verification",
            category="domain_structure",
            severity="low",
            description=(
                f"The domain uses the '.{parsed.public_suffix}' extension, which appears on "
                "the configurable scrutiny list because low-cost or temporary registrations are "
                "often seen on such extensions. Legitimate websites also use uncommon TLDs, so "
                "a TLD alone is never proof of phishing."
            ),
            recommendation=(
                "Verify the organization behind the site independently before trusting it."
            ),
            evidence={"public_suffix": parsed.public_suffix},
        )
    ]


def _classify_redirect_target(
    value: str,
    current_registered_domain: str | None,
    current_hostname: str,
    is_named_redirect_param: bool,
) -> str | None:
    """Classify a query parameter value as 'external', 'local', or None.

    Checks ANY query parameter containing an explicit http(s):// or // URL so
    open redirects under unlisted parameter names are still caught, while avoiding
    false escalation when an explicit URL points to the same registered domain.
    """
    stripped = value.strip()
    if not stripped:
        return None

    if _EXPLICIT_URL_PREFIX_RE.match(stripped):
        candidate = f"https:{stripped}" if stripped.startswith("//") else stripped
        try:
            target_host = (urlsplit(candidate).hostname or "").lower()
        except ValueError:
            return "external"
        if not target_host:
            return "local" if is_named_redirect_param else None
        target_reg = extract_registered_domain(target_host) or target_host
        current_reg = current_registered_domain or current_hostname.lower()
        return "external" if target_reg != current_reg else "local"

    if is_named_redirect_param:
        if _DOMAIN_LIKE_VALUE_RE.match(stripped):
            target_host = stripped.split("/", 1)[0].lower()
            target_reg = extract_registered_domain(target_host) or target_host
            current_reg = current_registered_domain or current_hostname.lower()
            return "external" if target_reg != current_reg else "local"
        return "local"

    return None


def rule_suspicious_path_or_query(
    ctx: URLAnalysisContext, config: AnalyzerConfig
) -> list[Finding]:
    """Contextually inspect path segments and query parameters without flagging blindly."""
    parsed = ctx.parsed
    path_lower = parsed.path.lower()
    path_tokens = [tok for tok in _TOKEN_SPLIT_RE.split(path_lower.strip("/")) if tok]

    matched_path_terms: list[str] = []
    for kw in config.path_context_keywords:
        if kw in path_tokens or (("-" in kw) and kw in path_lower):
            matched_path_terms.append(kw)
    matched_path_terms = sorted(set(matched_path_terms))

    external_redirect_params: list[str] = []
    local_redirect_params: list[str] = []
    sensitive_params: list[str] = []
    obfuscated_params: list[str] = []

    raw_query_lower = ctx.raw_query.lower()
    double_encoded_query = "%25" in raw_query_lower

    for name, value in ctx.query_params:
        name_lower = name.lower()
        value_stripped = value.strip()
        redirect_kind = _classify_redirect_target(
            value=value_stripped,
            current_registered_domain=parsed.registered_domain,
            current_hostname=parsed.hostname,
            is_named_redirect_param=(name_lower in config.redirect_param_names),
        )
        if redirect_kind == "external":
            external_redirect_params.append(name)
        elif redirect_kind == "local":
            local_redirect_params.append(name)

        if name_lower in config.sensitive_param_names:
            sensitive_params.append(name)
        if _BASE64_LIKE_RE.match(value_stripped):
            obfuscated_params.append(name)

    has_elevated_signal = bool(
        external_redirect_params or sensitive_params or obfuscated_params or double_encoded_query
    )
    has_contextual_signal = bool(matched_path_terms or local_redirect_params)

    if not has_elevated_signal and not has_contextual_signal:
        return []

    if has_elevated_signal:
        reasons: list[str] = []
        if external_redirect_params:
            reasons.append(
                f"query parameter(s) ({', '.join(sorted(set(external_redirect_params)))}) referencing an external URL or domain"
            )
        if sensitive_params:
            reasons.append(
                f"sensitive parameter name(s) ({', '.join(sorted(set(sensitive_params)))}) in the query string"
            )
        if obfuscated_params or double_encoded_query:
            reasons.append("encoded or opaque query parameter values")
        if matched_path_terms:
            reasons.append(
                f"account/authentication path wording ({', '.join(matched_path_terms)})"
            )

        return [
            Finding(
                rule_id="SUSPICIOUS_PATH_OR_QUERY",
                title="Potentially sensitive path or redirect query pattern",
                category="path_and_query",
                severity="medium",
                description=(
                    "The URL contains " + "; ".join(reasons) + ". "
                    "While legitimate authentication flows also use redirect and login parameters, "
                    "cross-domain redirect parameters and opaque query strings can be misused in phishing links."
                ),
                recommendation=(
                    "Check both the main domain and any redirect destination parameter before "
                    "signing in or submitting sensitive information."
                ),
                evidence={
                    "path_keywords": matched_path_terms,
                    "external_redirect_params": sorted(set(external_redirect_params)),
                    "sensitive_param_names": sorted(set(sensitive_params)),
                    "double_encoded_query": double_encoded_query,
                },
            )
        ]

    return [
        Finding(
            rule_id="SUSPICIOUS_PATH_OR_QUERY",
            title="Account or login-related wording in URL path",
            category="path_and_query",
            severity="low",
            description=(
                "The URL path or query contains account-related wording "
                f"({', '.join(matched_path_terms or sorted(set(local_redirect_params)))}). "
                "Legitimate websites routinely use these paths, so this finding is purely a "
                "contextual reminder to confirm you are on the genuine domain before signing in."
            ),
            recommendation=(
                "Verify the registered domain name carefully before entering login credentials."
            ),
            evidence={
                "path_keywords": matched_path_terms,
                "redirect_param_names": sorted(set(local_redirect_params)),
            },
        )
    ]


def rule_trailing_dot_hostname(
    ctx: URLAnalysisContext, config: AnalyzerConfig
) -> list[Finding]:
    """Detect explicit trailing root dots on hostnames, especially immediately before '#fragment'."""
    parsed = ctx.parsed
    if parsed.is_ip_address or not (parsed.has_trailing_dot or ctx.raw_hostname.endswith(".")):
        return []

    dot_before_fragment = bool(
        parsed.fragment is not None
        and _TRAILING_DOT_BEFORE_FRAGMENT_RE.match(parsed.original_url)
    )
    if dot_before_fragment:
        return [
            Finding(
                rule_id="TRAILING_DOT_HOSTNAME",
                title="Trailing dot hostname immediately followed by '#' fragment delimiter",
                category="authority_structure",
                severity="medium",
                description=(
                    f"The raw authority hostname ('{ctx.raw_hostname}') ends with a trailing dot "
                    "immediately followed by a '#' fragment delimiter with no '/' path separator. "
                    f"Browsers terminate the destination host at '{parsed.hostname}' and treat "
                    f"'#{parsed.fragment}' purely as a client-side fragment, even though the dot "
                    "before '#' can make the link resemble one continuous domain name."
                ),
                recommendation=(
                    f"Verify who operates the actual destination hostname ('{parsed.hostname}') "
                    "and treat text after '#' as a local fragment rather than part of the domain."
                ),
                evidence={
                    "raw_hostname": ctx.raw_hostname,
                    "normalized_hostname": parsed.hostname,
                    "dot_before_fragment": True,
                    "registered_domain": parsed.registered_domain,
                },
            )
        ]

    return [
        Finding(
            rule_id="TRAILING_DOT_HOSTNAME",
            title="Hostname contains trailing root dot notation",
            category="domain_structure",
            severity="low",
            description=(
                f"The submitted hostname ('{ctx.raw_hostname}') ended with a trailing dot ('.'), "
                f"which was normalized to '{parsed.hostname}'. While trailing root dots are "
                "valid DNS notation, they are unusual in everyday links and can obscure domain boundaries."
            ),
            recommendation=(
                f"Confirm the intended destination domain ('{parsed.hostname}') before trusting the link."
            ),
            evidence={
                "raw_hostname": ctx.raw_hostname,
                "normalized_hostname": parsed.hostname,
                "dot_before_fragment": False,
                "registered_domain": parsed.registered_domain,
            },
        )
    ]


def rule_single_label_hostname(
    ctx: URLAnalysisContext, config: AnalyzerConfig
) -> list[Finding]:
    """Flag single-label hostnames lacking a public domain suffix (excluding localhost)."""
    parsed = ctx.parsed
    if parsed.is_ip_address or not parsed.hostname:
        return []
    if "." in parsed.hostname or parsed.hostname == "localhost":
        return []

    return [
        Finding(
            rule_id="SINGLE_LABEL_HOSTNAME",
            title="Single-label hostname without a public domain suffix",
            category="domain_structure",
            severity="low",
            description=(
                f"The hostname '{parsed.hostname}' has only a single label and no top-level domain "
                "(for example '.com' or '.org'). Single-label hosts cannot be public Internet websites "
                "and resolve only within local or internal networks."
            ),
            recommendation=(
                "Only proceed if you intentionally opened an internal or local-network resource."
            ),
            evidence={"hostname": parsed.hostname},
        )
    ]


def rule_fragment_context(
    ctx: URLAnalysisContext, config: AnalyzerConfig
) -> list[Finding]:
    """Inspect non-empty URL fragments contextually without conflating them with the hostname."""
    parsed = ctx.parsed
    if not parsed.fragment:
        return []

    frag = parsed.fragment.strip()
    if not frag:
        return []

    frag_lower = frag.lower()
    frag_tokens = [tok for tok in _TOKEN_SPLIT_RE.split(frag_lower.strip("/")) if tok]

    lure_terms = sorted(
        {
            tok
            for tok in frag_tokens
            if tok in config.path_context_keywords or tok in config.security_lure_tokens
        }
    )
    domain_candidates = _FRAGMENT_DOMAIN_TOKEN_RE.findall(frag_lower)
    domain_like_tokens = [
        cand
        for cand in domain_candidates
        if cand.split(".")[-1].isalpha() and len(cand.split(".")[-1]) >= 2
    ]

    has_embedded_url = bool(
        _EXPLICIT_URL_PREFIX_RE.search(frag)
        or "http://" in frag_lower
        or "https://" in frag_lower
    )
    has_at_host = bool(_FRAGMENT_AT_HOST_RE.search(frag_lower))
    has_unusual_tld_in_frag = any(
        cand.split(".")[-1] in config.unusual_tlds for cand in domain_like_tokens
    )
    has_brand_in_frag = any(tok in config.brand_references for tok in frag_tokens)
    trailing_dot_before_frag = bool(
        (parsed.has_trailing_dot or ctx.raw_hostname.endswith("."))
        and _TRAILING_DOT_BEFORE_FRAGMENT_RE.match(parsed.original_url)
    )

    is_domain_continuation_risk = bool(
        domain_like_tokens
        and (
            lure_terms
            or has_unusual_tld_in_frag
            or has_brand_in_frag
            or trailing_dot_before_frag
        )
    )
    is_elevated = has_embedded_url or has_at_host or is_domain_continuation_risk

    if is_elevated:
        return [
            Finding(
                rule_id="SUSPICIOUS_FRAGMENT_PATTERN",
                title="Domain-like, redirect, or credential pattern inside URL fragment",
                category="path_and_query",
                severity="medium",
                description=(
                    f"The URL fragment ('#{frag}') contains domain-like, redirect, or security "
                    f"wording even though '#' fragments do not change the destination host "
                    f"('{parsed.hostname}'). Attackers sometimes place familiar domains or "
                    "login wording after '#' to confuse readers about the actual website."
                ),
                recommendation=(
                    f"Remember that browsers connect to '{parsed.hostname}', not '{frag}'. "
                    "Verify the true hostname before trusting this link."
                ),
                evidence={
                    "fragment_lure_terms": lure_terms,
                    "fragment_domain_tokens": domain_like_tokens,
                    "has_embedded_url": has_embedded_url,
                    "destination_hostname": parsed.hostname,
                },
            )
        ]

    if lure_terms:
        return [
            Finding(
                rule_id="SUSPICIOUS_FRAGMENT_PATTERN",
                title="Account or login-related wording inside URL fragment",
                category="path_and_query",
                severity="low",
                description=(
                    f"The URL fragment ('#{frag}') includes account or authentication wording "
                    f"({', '.join(lure_terms)}). Web apps commonly use fragments for client-side "
                    "navigation, so this is only a contextual reminder to verify the host."
                ),
                recommendation=(
                    f"Confirm that '{parsed.hostname}' is the expected domain before signing in."
                ),
                evidence={
                    "fragment_lure_terms": lure_terms,
                    "fragment_domain_tokens": [],
                    "has_embedded_url": False,
                    "destination_hostname": parsed.hostname,
                },
            )
        ]

    return []


DEFAULT_RULES: tuple[RuleFunc, ...] = (
    rule_ip_hostname,
    rule_authority_userinfo,
    rule_trailing_dot_hostname,
    rule_single_label_hostname,
    rule_punycode_idn,
    rule_brand_impersonation,
    rule_hostname_security_lure,
    rule_excessive_subdomains,
    rule_url_shortener,
    rule_unusual_tld,
    rule_url_length,
    rule_http_protocol,
    rule_suspicious_path_or_query,
    rule_fragment_context,
)


def run_detection_rules(
    ctx: URLAnalysisContext,
    config: AnalyzerConfig | None = None,
    rules: tuple[RuleFunc, ...] = DEFAULT_RULES,
) -> list[Finding]:
    """Execute all configured static detection rules against parsed URL context."""
    active_config = config if config is not None else get_default_config()
    findings: list[Finding] = []
    brand_flagged = False

    for rule in rules:
        if rule is rule_hostname_security_lure and brand_flagged:
            continue
        rule_findings = rule(ctx, active_config)
        if rule is rule_brand_impersonation and rule_findings:
            brand_flagged = True
        findings.extend(rule_findings)

    return findings
