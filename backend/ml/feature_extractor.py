"""Deterministic, bias-resistant lexical feature extraction for phishing URL analysis.

Design goals:
- Reuse `URLAnalysisContext` from `backend.analyzer.url_parser` without re-parsing.
- Never visit submitted URLs, resolve DNS, or make network calls.
- Exclude `is_https` and leading `www.` prefix from lexical features so the classifier
  cannot rely on dataset collection biases (e.g., HTTP-heavy legacy phishing feeds or
  `www.`-prefixed benign crawls).
- Maintain a versioned, fixed-order feature schema (`FEATURE_SCHEMA_VERSION`, `FEATURE_NAMES`)
  shared identically between training and offline inference.
"""

from __future__ import annotations

from collections import Counter
import math
import re
from urllib.parse import urlsplit

from backend.analyzer.config import AnalyzerConfig, get_default_config
from backend.analyzer.rules import (
    _extract_hostname_tokens,
    _extract_label_scripts,
)
from backend.analyzer.url_parser import (
    URLAnalysisContext,
    extract_registered_domain,
    parse_and_validate_url,
)

FEATURE_SCHEMA_VERSION = "1.1.0"

FEATURE_NAMES: tuple[str, ...] = (
    "effective_url_char_len",
    "hostname_length",
    "registered_domain_length",
    "tld_length",
    "path_length",
    "query_length",
    "subdomain_count",
    "path_segment_count",
    "query_param_count",
    "dot_count_host",
    "hyphen_count_host",
    "hyphen_count_path_query",
    "underscore_count",
    "special_sep_count",
    "digit_ratio_host",
    "digit_ratio_path_query",
    "alpha_ratio_host",
    "special_ratio_url",
    "entropy_sld",
    "entropy_path_query",
    "max_consecutive_digits_host",
    "max_consecutive_consonants_sld",
    "is_ip_address",
    "has_credentials",
    "has_punycode",
    "has_mixed_script",
    "has_non_default_port",
    "max_label_length_host",
    "mean_label_length_host",
    "lure_token_count_host",
    "has_external_url_in_query",
    "has_double_encoding_or_opaque_query",
    "vowel_ratio_sld",
    "digit_alpha_transition_ratio_host",
)

_TOKEN_SPLIT_RE = re.compile(r"[.\-_]+")
_EXPLICIT_URL_PREFIX_RE = re.compile(r"^(?:https?://|//)", re.IGNORECASE)
_BASE64_LIKE_RE = re.compile(r"^[A-Za-z0-9+/_-]{40,}={0,2}$")
_VOWELS = frozenset("aeiou")
_SPECIAL_SEPS = frozenset("?=&%@;~")


def shannon_entropy(text: str) -> float:
    """Compute base-2 Shannon entropy of `text` in bits per character."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = 0.0
    for count in counts.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return entropy


def _max_run(text: str, predicate) -> int:
    best = 0
    current = 0
    for ch in text:
        if predicate(ch):
            current += 1
            if current > best:
                best = current
        else:
            current = 0
    return best


def _digit_alpha_transitions(text: str) -> int:
    transitions = 0
    prev_kind: str | None = None
    for ch in text:
        if ch.isdigit():
            kind = "d"
        elif ch.isalpha():
            kind = "a"
        else:
            kind = None
        if prev_kind and kind and kind != prev_kind:
            transitions += 1
        if kind:
            prev_kind = kind
    return transitions


def _strip_leading_www(hostname: str) -> str:
    lowered = hostname.lower()
    if lowered.startswith("www.") and len(lowered) > 4:
        return lowered[4:]
    return lowered


def extract_feature_dict(
    ctx: URLAnalysisContext, config: AnalyzerConfig | None = None
) -> dict[str, float]:
    """Extract a fixed-schema dictionary of numeric lexical features from `URLAnalysisContext`."""
    active_config = config if config is not None else get_default_config()
    parsed = ctx.parsed

    effective_host = (
        parsed.hostname if parsed.is_ip_address else _strip_leading_www(parsed.hostname)
    )
    path = parsed.path or "/"
    raw_query = ctx.raw_query or ""
    path_query = f"{path}?{raw_query}" if raw_query else path
    combined_effective = f"{effective_host}{path_query}"

    effective_url_char_len = float(len(combined_effective))
    hostname_length = float(len(effective_host))
    registered_domain = parsed.registered_domain or ""
    registered_domain_length = float(len(registered_domain))
    tld_length = float(len(parsed.public_suffix or ""))
    path_length = float(0 if path == "/" else len(path))
    query_length = float(len(raw_query))

    if parsed.is_ip_address or not parsed.subdomain:
        subdomain_labels: list[str] = []
    else:
        subdomain_labels = [
            lbl for lbl in parsed.subdomain.split(".") if lbl and lbl != "www"
        ]
    subdomain_count = float(len(subdomain_labels))

    path_segments = [seg for seg in path.split("/") if seg]
    path_segment_count = float(len(path_segments))
    query_param_count = float(len(ctx.query_params))

    dot_count_host = float(effective_host.count("."))
    hyphen_count_host = float(effective_host.count("-"))
    hyphen_count_path_query = float(path_query.count("-"))
    underscore_count = float(combined_effective.count("_"))
    special_sep_count = float(
        sum(1 for ch in path_query if ch in _SPECIAL_SEPS)
        + (1 if parsed.has_credentials else 0)
    )

    host_len_safe = max(len(effective_host), 1)
    pq_len_safe = max(len(path_query), 1)
    comb_len_safe = max(len(combined_effective), 1)

    digit_count_host = sum(1 for ch in effective_host if ch.isdigit())
    alpha_count_host = sum(1 for ch in effective_host if ch.isalpha())
    digit_count_pq = sum(1 for ch in path_query if ch.isdigit())
    special_count_url = sum(1 for ch in combined_effective if not ch.isalnum())

    digit_ratio_host = digit_count_host / host_len_safe
    digit_ratio_path_query = digit_count_pq / pq_len_safe
    alpha_ratio_host = alpha_count_host / host_len_safe
    special_ratio_url = special_count_url / comb_len_safe

    # SLD extraction for entropy and consonant/vowel statistics
    if parsed.is_ip_address:
        sld = effective_host
    elif registered_domain and parsed.public_suffix and registered_domain.endswith(
        f".{parsed.public_suffix}"
    ):
        sld = registered_domain[: -(len(parsed.public_suffix) + 1)]
    else:
        sld = effective_host.split(".", 1)[0]

    entropy_sld = shannon_entropy(sld)
    entropy_path_query = 0.0 if path_query == "/" else shannon_entropy(path_query)

    max_consecutive_digits_host = float(_max_run(effective_host, str.isdigit))
    max_consecutive_consonants_sld = float(
        _max_run(sld.lower(), lambda c: c.isalpha() and c not in _VOWELS)
    )

    is_ip_address = 1.0 if parsed.is_ip_address else 0.0
    has_credentials = 1.0 if parsed.has_credentials else 0.0

    has_punycode = 0.0
    has_mixed_script = 0.0
    if not parsed.is_ip_address and parsed.ascii_hostname:
        if any(lbl.startswith("xn--") for lbl in parsed.ascii_hostname.split(".")):
            has_punycode = 1.0
            u_host = parsed.unicode_hostname or parsed.ascii_hostname
            for u_lbl in u_host.split("."):
                scripts = _extract_label_scripts(u_lbl)
                if "LATIN" in scripts and len(scripts) > 1:
                    has_mixed_script = 1.0
                    break

    has_non_default_port = (
        1.0 if (parsed.port is not None and parsed.port not in (80, 443)) else 0.0
    )

    host_labels = [lbl for lbl in effective_host.split(".") if lbl] or [effective_host]
    max_label_length_host = float(max(len(lbl) for lbl in host_labels))
    mean_label_length_host = sum(len(lbl) for lbl in host_labels) / len(host_labels)

    _, subdomain_tokens, sld_tokens = _extract_hostname_tokens(ctx)
    lure_token_count_host = float(
        len(
            {
                tok
                for tok in (subdomain_tokens + sld_tokens)
                if tok in active_config.security_lure_tokens
            }
        )
    )

    has_external_url_in_query = 0.0
    has_double_encoding_or_opaque_query = 1.0 if "%25" in raw_query.lower() else 0.0
    current_reg = parsed.registered_domain or parsed.hostname
    for _, value in ctx.query_params:
        stripped = value.strip()
        if _EXPLICIT_URL_PREFIX_RE.match(stripped):
            candidate = f"https:{stripped}" if stripped.startswith("//") else stripped
            try:
                target_host = (urlsplit(candidate).hostname or "").lower()
            except ValueError:
                target_host = ""
            if target_host:
                target_reg = extract_registered_domain(target_host) or target_host
                if target_reg != current_reg:
                    has_external_url_in_query = 1.0
        if _BASE64_LIKE_RE.match(stripped):
            has_double_encoding_or_opaque_query = 1.0

    sld_alpha = [ch for ch in sld.lower() if ch.isalpha()]
    vowel_ratio_sld = (
        sum(1 for ch in sld_alpha if ch in _VOWELS) / len(sld_alpha)
        if sld_alpha
        else 0.0
    )
    digit_alpha_transition_ratio_host = (
        _digit_alpha_transitions(effective_host) / host_len_safe
    )

    return {
        "effective_url_char_len": effective_url_char_len,
        "hostname_length": hostname_length,
        "registered_domain_length": registered_domain_length,
        "tld_length": tld_length,
        "path_length": path_length,
        "query_length": query_length,
        "subdomain_count": subdomain_count,
        "path_segment_count": path_segment_count,
        "query_param_count": query_param_count,
        "dot_count_host": dot_count_host,
        "hyphen_count_host": hyphen_count_host,
        "hyphen_count_path_query": hyphen_count_path_query,
        "underscore_count": underscore_count,
        "special_sep_count": special_sep_count,
        "digit_ratio_host": digit_ratio_host,
        "digit_ratio_path_query": digit_ratio_path_query,
        "alpha_ratio_host": alpha_ratio_host,
        "special_ratio_url": special_ratio_url,
        "entropy_sld": entropy_sld,
        "entropy_path_query": entropy_path_query,
        "max_consecutive_digits_host": max_consecutive_digits_host,
        "max_consecutive_consonants_sld": max_consecutive_consonants_sld,
        "is_ip_address": is_ip_address,
        "has_credentials": has_credentials,
        "has_punycode": has_punycode,
        "has_mixed_script": has_mixed_script,
        "has_non_default_port": has_non_default_port,
        "max_label_length_host": max_label_length_host,
        "mean_label_length_host": mean_label_length_host,
        "lure_token_count_host": lure_token_count_host,
        "has_external_url_in_query": has_external_url_in_query,
        "has_double_encoding_or_opaque_query": has_double_encoding_or_opaque_query,
        "vowel_ratio_sld": vowel_ratio_sld,
        "digit_alpha_transition_ratio_host": digit_alpha_transition_ratio_host,
    }


def extract_feature_vector(
    ctx: URLAnalysisContext, config: AnalyzerConfig | None = None
) -> list[float]:
    """Return numeric features ordered strictly according to `FEATURE_NAMES`."""
    feature_map = extract_feature_dict(ctx, config=config)
    return [feature_map[name] for name in FEATURE_NAMES]


def extract_features_from_url(
    raw_url: str, config: AnalyzerConfig | None = None
) -> list[float]:
    """Validate/parse `raw_url` and extract its ordered lexical feature vector."""
    ctx = parse_and_validate_url(raw_url)
    return extract_feature_vector(ctx, config=config)
