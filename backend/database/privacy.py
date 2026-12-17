"""Privacy sanitization helpers for ThreatScan persistent SQLite storage.

Rules:
- Embedded authority credentials (`user:pass@host` or `token@host`) are ALWAYS masked
  (`user:***@host` or `***@host`) before persistence.
- Query parameter values whose names match configured sensitive names, email-like values
  containing `@`, or opaque high-entropy/JWT tokens are redacted to `***REDACTED***`.
- Fragment secret parameters (`#access_token=...`, `#token=...`, etc.) are redacted to
  `***REDACTED***`.
- Query parameter names, findings, scores, ML assessments, and reputation verdicts are
  preserved intact so saved records remain authentic.
"""

from __future__ import annotations

import re
from typing import Optional
from urllib.parse import urlencode, urlsplit, urlunsplit

from backend.analyzer.config import AnalyzerConfig, ConfigurationError, get_default_config
from backend.analyzer.models import AnalyzeResponse
from backend.analyzer.url_parser import URLAnalysisContext
from backend.intelligence.reputation import _EXTRA_SENSITIVE_PARAM_NAMES

REDACTED_VALUE = "REDACTED"

_FRAGMENT_SECRET_KV_RE = re.compile(
    r"((?:^|[&#])(?:access_token|id_token|refresh_token|token|secret|password|code|api_key)=)([^&#]*)",
    re.IGNORECASE,
)
_JWT_LIKE_RE = re.compile(r"^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?$")
_OPAQUE_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/_-]{40,}={0,2}$")


def _sensitive_param_set(config: Optional[AnalyzerConfig]) -> frozenset[str]:
    if config is not None:
        return config.sensitive_param_names | _EXTRA_SENSITIVE_PARAM_NAMES
    try:
        return get_default_config().sensitive_param_names | _EXTRA_SENSITIVE_PARAM_NAMES
    except ConfigurationError:
        return _EXTRA_SENSITIVE_PARAM_NAMES


def _is_sensitive_query_pair(
    name: str, value: str, sensitive_names: frozenset[str]
) -> bool:
    name_lower = name.strip().lower()
    val_stripped = value.strip()
    if name_lower in sensitive_names:
        return True
    if "@" in val_stripped and not val_stripped.startswith(("http://", "https://")):
        return True
    if _JWT_LIKE_RE.match(val_stripped) or _OPAQUE_TOKEN_RE.match(val_stripped):
        return True
    return False


def redact_url_for_storage(
    raw_or_normalized_url: str,
    ctx: URLAnalysisContext,
    config: Optional[AnalyzerConfig] = None,
) -> str:
    """Return a privacy-safe URL string suitable for SQLite cache/history persistence."""
    sensitive_names = _sensitive_param_set(config)
    split = urlsplit(raw_or_normalized_url)

    # Mask any raw authority userinfo identically to normalized_url rules.
    netloc = split.netloc
    if "@" in netloc:
        userinfo, hostport = netloc.rsplit("@", 1)
        safe_userinfo = (
            f"{userinfo.split(':', 1)[0]}:***" if ":" in userinfo else "***"
        )
        netloc = f"{safe_userinfo}@{hostport}"

    # Redact sensitive query parameter values while preserving parameter order/names.
    if ctx.query_params:
        redacted_pairs: list[tuple[str, str]] = []
        for name, value in ctx.query_params:
            if _is_sensitive_query_pair(name, value, sensitive_names):
                redacted_pairs.append((name, REDACTED_VALUE))
            else:
                redacted_pairs.append((name, value))
        query = urlencode(redacted_pairs, doseq=True)
    else:
        query = split.query

    fragment = split.fragment
    if fragment:
        fragment = _FRAGMENT_SECRET_KV_RE.sub(
            lambda m: f"{m.group(1)}{REDACTED_VALUE}", fragment
        )

    path = split.path if split.path else "/"
    return urlunsplit((split.scheme.lower(), netloc, path, query, fragment))


def sanitize_response_for_storage(
    response: AnalyzeResponse,
    ctx: URLAnalysisContext,
    config: Optional[AnalyzerConfig] = None,
) -> tuple[str, str, AnalyzeResponse]:
    """Produce `(safe_url, safe_normalized_url, redacted_AnalyzeResponse)` for SQLite."""
    safe_url = redact_url_for_storage(ctx.parsed.original_url, ctx, config=config)
    safe_normalized = redact_url_for_storage(ctx.parsed.normalized_url, ctx, config=config)
    safe_fragment = (
        _FRAGMENT_SECRET_KV_RE.sub(
            lambda m: f"{m.group(1)}{REDACTED_VALUE}", ctx.parsed.fragment
        )
        if ctx.parsed.fragment
        else None
    )

    safe_parsed = ctx.parsed.model_copy(
        update={
            "original_url": safe_url,
            "normalized_url": safe_normalized,
            "fragment": safe_fragment,
        }
    )
    safe_response = response.model_copy(
        update={
            "url": safe_url,
            "parsed_url": safe_parsed,
        }
    )
    return safe_url, safe_normalized, safe_response
