"""Privacy-first VirusTotal API v3 URL reputation lookup module.

Security & Privacy Guarantees:
- Opt-in only: never invoked unless the caller explicitly requests reputation lookup.
- Lookup-only (`GET /api/v3/urls/{id}`): NEVER submits new URLs (`POST /api/v3/urls`),
  never crawls target URLs, never follows redirects, and never executes page content.
- Refuses external lookup and returns `skipped_sensitive_url` when a URL contains
  embedded authority credentials, rather than modifying the URL or sending secrets.
- Reads `VIRUSTOTAL_API_KEY` solely from environment variables and never exposes or
  logs the key or full sensitive URLs.
- Bounded, privacy-keyed in-memory TTL cache (SHA-256 of VT URL ID) caches only
  `found` / `not_found` results and deduplicates concurrent identical lookups.
"""

from __future__ import annotations

import base64
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import os
import re
import threading
import time
from typing import Literal, Optional
from urllib.parse import urlsplit

import httpx

from backend.analyzer.config import AnalyzerConfig, ConfigurationError, get_default_config
from backend.analyzer.url_parser import URLAnalysisContext

VIRUSTOTAL_API_BASE = "https://www.virustotal.com/api/v3"
DEFAULT_TIMEOUT = httpx.Timeout(connect=3.0, read=7.0, write=3.0, pool=3.0)
DEFAULT_CACHE_MAX_ENTRIES = 256
DEFAULT_CACHE_TTL_SECONDS = 300

_EXTRA_SENSITIVE_PARAM_NAMES = frozenset(
    {
        "auth",
        "key",
        "api_key",
        "apikey",
        "access_token",
        "id_token",
        "refresh_token",
        "session",
        "sessionid",
        "sid",
        "jwt",
        "code",
        "reset_token",
        "verification_code",
        "email",
    }
)
_FRAGMENT_SECRET_RE = re.compile(
    r"(?:^|[&#])(access_token|id_token|refresh_token|token|secret|password|code|api_key)=",
    re.IGNORECASE,
)
_JWT_LIKE_RE = re.compile(r"^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?$")
_OPAQUE_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/_-]{40,}={0,2}$")

ReputationState = Literal[
    "not_requested",
    "not_configured",
    "skipped_sensitive_url",
    "found",
    "not_found",
    "rate_limited",
    "timeout",
    "unavailable",
    "error",
]


@dataclass(frozen=True)
class ReputationStatsResult:
    """Engine verdict counts reported by VirusTotal `last_analysis_stats`."""

    malicious: int
    suspicious: int
    harmless: int
    undetected: int
    timeout: int
    total_engines: int


@dataclass(frozen=True)
class ReputationLookupResult:
    """Structured external threat-intelligence lookup result."""

    status: ReputationState
    provider: Optional[str] = "virustotal"
    checked: bool = False
    cached: bool = False
    stats: Optional[ReputationStatsResult] = None
    last_analysis_date: Optional[int] = None
    last_analysis_utc: Optional[str] = None
    detail: str = ""


def _has_embedded_credentials(ctx: URLAnalysisContext) -> bool:
    """Detect whether the analyzed URL contains embedded authority credentials/userinfo."""
    return bool(
        ctx.parsed.has_credentials
        or ctx.raw_userinfo is not None
        or "@" in urlsplit(ctx.parsed.normalized_url).netloc
    )


def _resolve_sensitive_param_names(config: Optional[AnalyzerConfig]) -> frozenset[str]:
    if config is not None:
        return config.sensitive_param_names | _EXTRA_SENSITIVE_PARAM_NAMES
    try:
        return get_default_config().sensitive_param_names | _EXTRA_SENSITIVE_PARAM_NAMES
    except ConfigurationError:
        return _EXTRA_SENSITIVE_PARAM_NAMES


def _detect_sensitive_url_detail(
    ctx: URLAnalysisContext, config: Optional[AnalyzerConfig] = None
) -> Optional[str]:
    """Return an explanatory skip reason if external lookup would disclose URL secrets."""
    if _has_embedded_credentials(ctx):
        return (
            "External reputation lookup was skipped because the URL contains "
            "embedded credentials."
        )

    sensitive_names = _resolve_sensitive_param_names(config)
    for name, value in ctx.query_params:
        name_lower = name.strip().lower()
        val_stripped = value.strip()
        if name_lower in sensitive_names:
            return (
                "External reputation lookup was skipped because the URL contains "
                "sensitive query parameters."
            )
        if "@" in val_stripped and not val_stripped.startswith(("http://", "https://")):
            return (
                "External reputation lookup was skipped because the URL contains "
                "sensitive query parameters."
            )
        if _JWT_LIKE_RE.match(val_stripped) or _OPAQUE_TOKEN_RE.match(val_stripped):
            return (
                "External reputation lookup was skipped because the URL contains "
                "opaque token-like query parameters."
            )

    if ctx.parsed.fragment and _FRAGMENT_SECRET_RE.search(ctx.parsed.fragment):
        return (
            "External reputation lookup was skipped because the URL fragment contains "
            "sensitive token parameters."
        )

    return None


def generate_virustotal_url_id(url: str) -> str:
    """Compute VirusTotal API v3 URL identifier (unpadded URL-safe Base64 of UTF-8 URL)."""
    if "@" in urlsplit(url).netloc:
        raise ValueError(
            "Refusing to generate external URL identifier for a URL with embedded credentials."
        )
    encoded = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii")
    return encoded.rstrip("=")


def _cache_key_for_url_id(url_id: str) -> str:
    """Hash the VirusTotal URL ID so raw URLs/query strings are not stored in cache keys."""
    return hashlib.sha256(url_id.encode("ascii")).hexdigest()


class ReputationCache:
    """Bounded, thread-safe in-memory TTL cache with per-key in-flight deduplication."""

    def __init__(
        self,
        max_entries: int = DEFAULT_CACHE_MAX_ENTRIES,
        ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
    ) -> None:
        self._max_entries = max(1, max_entries)
        self._ttl_seconds = max(0.0, ttl_seconds)
        self._store: OrderedDict[str, tuple[float, ReputationLookupResult]] = OrderedDict()
        self._guard = threading.Lock()
        self._inflight_locks: dict[str, threading.Lock] = {}

    def get(self, key: str) -> Optional[ReputationLookupResult]:
        if self._ttl_seconds <= 0:
            return None
        now = time.monotonic()
        with self._guard:
            entry = self._store.get(key)
            if entry is None:
                return None
            expires_at, result = entry
            if now >= expires_at:
                del self._store[key]
                return None
            self._store.move_to_end(key)
            return ReputationLookupResult(
                status=result.status,
                provider=result.provider,
                checked=result.checked,
                cached=True,
                stats=result.stats,
                last_analysis_date=result.last_analysis_date,
                last_analysis_utc=result.last_analysis_utc,
                detail=result.detail,
            )

    def set(self, key: str, result: ReputationLookupResult) -> None:
        if self._ttl_seconds <= 0 or result.status not in ("found", "not_found"):
            return
        expires_at = time.monotonic() + self._ttl_seconds
        with self._guard:
            if key in self._store:
                self._store.move_to_end(key)
            self._store[key] = (expires_at, result)
            while len(self._store) > self._max_entries:
                self._store.popitem(last=False)

    def lock_for_key(self, key: str) -> threading.Lock:
        with self._guard:
            lock = self._inflight_locks.get(key)
            if lock is None:
                lock = threading.Lock()
                # Bound auxiliary lock table so memory cannot grow unboundedly.
                if len(self._inflight_locks) > self._max_entries * 4:
                    self._inflight_locks = {
                        k: v for k, v in self._inflight_locks.items() if v.locked()
                    }
                self._inflight_locks[key] = lock
            return lock

    def clear(self) -> None:
        with self._guard:
            self._store.clear()
            self._inflight_locks.clear()


_DEFAULT_CACHE = ReputationCache()


def get_virustotal_api_key() -> Optional[str]:
    """Read `VIRUSTOTAL_API_KEY` from environment variables; return None if unset/blank."""
    raw = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    return raw if raw else None


def _safe_non_negative_int(value: object) -> Optional[int]:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _parse_virustotal_report(payload: object) -> ReputationLookupResult:
    """Validate and parse untrusted VirusTotal `/urls/{id}` JSON response."""
    if not isinstance(payload, dict):
        return ReputationLookupResult(
            status="error",
            provider="virustotal",
            checked=False,
            detail="External reputation provider returned an unexpected payload format.",
        )

    data = payload.get("data")
    if not isinstance(data, dict):
        return ReputationLookupResult(
            status="error",
            provider="virustotal",
            checked=False,
            detail="External reputation response is missing the report data object.",
        )

    attributes = data.get("attributes")
    if not isinstance(attributes, dict):
        return ReputationLookupResult(
            status="error",
            provider="virustotal",
            checked=False,
            detail="External reputation response is missing report attributes.",
        )

    raw_stats = attributes.get("last_analysis_stats")
    if not isinstance(raw_stats, dict):
        return ReputationLookupResult(
            status="error",
            provider="virustotal",
            checked=False,
            detail="External reputation response is missing engine analysis statistics.",
        )

    parsed_counts: dict[str, int] = {}
    for key in ("malicious", "suspicious", "harmless", "undetected", "timeout"):
        val = raw_stats.get(key, 0)
        safe_val = _safe_non_negative_int(val)
        if safe_val is None:
            return ReputationLookupResult(
                status="error",
                provider="virustotal",
                checked=False,
                detail="External reputation statistics contained invalid count values.",
            )
        parsed_counts[key] = safe_val

    total_engines = sum(parsed_counts.values())
    stats = ReputationStatsResult(
        malicious=parsed_counts["malicious"],
        suspicious=parsed_counts["suspicious"],
        harmless=parsed_counts["harmless"],
        undetected=parsed_counts["undetected"],
        timeout=parsed_counts["timeout"],
        total_engines=total_engines,
    )

    last_date_raw = attributes.get("last_analysis_date")
    last_date: Optional[int] = None
    last_utc: Optional[str] = None
    if isinstance(last_date_raw, int) and not isinstance(last_date_raw, bool) and last_date_raw > 0:
        last_date = last_date_raw
        last_utc = datetime.fromtimestamp(last_date_raw, tz=timezone.utc).isoformat()

    return ReputationLookupResult(
        status="found",
        provider="virustotal",
        checked=True,
        cached=False,
        stats=stats,
        last_analysis_date=last_date,
        last_analysis_utc=last_utc,
        detail="Existing VirusTotal URL report retrieved.",
    )


def lookup_url_reputation(
    ctx: URLAnalysisContext,
    *,
    include_reputation: bool = False,
    api_key: Optional[str] = None,
    http_client: Optional[httpx.Client] = None,
    cache: Optional[ReputationCache] = _DEFAULT_CACHE,
    timeout: httpx.Timeout = DEFAULT_TIMEOUT,
    config: Optional[AnalyzerConfig] = None,
) -> ReputationLookupResult:
    """Perform an opt-in, read-only VirusTotal URL reputation lookup."""
    if not include_reputation:
        return ReputationLookupResult(
            status="not_requested",
            provider="virustotal",
            checked=False,
            detail="External reputation lookup was not requested (opt-in disabled).",
        )

    sensitive_detail = _detect_sensitive_url_detail(ctx, config=config)
    if sensitive_detail is not None:
        return ReputationLookupResult(
            status="skipped_sensitive_url",
            provider="virustotal",
            checked=False,
            cached=False,
            detail=sensitive_detail,
        )

    resolved_key = api_key.strip() if isinstance(api_key, str) else get_virustotal_api_key()
    if not resolved_key:
        return ReputationLookupResult(
            status="not_configured",
            provider="virustotal",
            checked=False,
            detail="VirusTotal API key is not configured on the backend.",
        )

    url_id = generate_virustotal_url_id(ctx.parsed.normalized_url)
    cache_key = _cache_key_for_url_id(url_id)

    if cache is not None:
        cached_hit = cache.get(cache_key)
        if cached_hit is not None:
            return cached_hit

    def _perform_get() -> ReputationLookupResult:
        # Re-check cache after acquiring per-key lock to deduplicate concurrent requests.
        if cache is not None:
            cached_after_lock = cache.get(cache_key)
            if cached_after_lock is not None:
                return cached_after_lock

        endpoint = f"{VIRUSTOTAL_API_BASE}/urls/{url_id}"
        headers = {
            "x-apikey": resolved_key,
            "accept": "application/json",
        }

        try:
            if http_client is not None:
                response = http_client.get(
                    endpoint, headers=headers, timeout=timeout, follow_redirects=False
                )
            else:
                with httpx.Client(timeout=timeout, follow_redirects=False) as client:
                    response = client.get(endpoint, headers=headers)
        except httpx.TimeoutException:
            return ReputationLookupResult(
                status="timeout",
                provider="virustotal",
                checked=False,
                detail="VirusTotal reputation lookup timed out.",
            )
        except httpx.HTTPError:
            return ReputationLookupResult(
                status="unavailable",
                provider="virustotal",
                checked=False,
                detail="Unable to reach VirusTotal reputation service.",
            )

        status_code = response.status_code
        if status_code == 200:
            try:
                payload = response.json()
            except ValueError:
                return ReputationLookupResult(
                    status="error",
                    provider="virustotal",
                    checked=False,
                    detail="VirusTotal returned non-JSON response data.",
                )
            result = _parse_virustotal_report(payload)
            if cache is not None and result.status == "found":
                cache.set(cache_key, result)
            return result

        if status_code == 404:
            result = ReputationLookupResult(
                status="not_found",
                provider="virustotal",
                checked=True,
                detail="No existing VirusTotal reputation record was found for this URL.",
            )
            if cache is not None:
                cache.set(cache_key, result)
            return result

        if status_code == 429:
            return ReputationLookupResult(
                status="rate_limited",
                provider="virustotal",
                checked=False,
                detail="VirusTotal API rate limit reached; please try again later.",
            )

        if status_code in (401, 403):
            return ReputationLookupResult(
                status="unavailable",
                provider="virustotal",
                checked=False,
                detail="VirusTotal authentication failed or access was denied.",
            )

        if 500 <= status_code < 600:
            return ReputationLookupResult(
                status="unavailable",
                provider="virustotal",
                checked=False,
                detail="VirusTotal service is temporarily unavailable.",
            )

        return ReputationLookupResult(
            status="error",
            provider="virustotal",
            checked=False,
            detail=f"VirusTotal returned an unexpected HTTP status ({status_code}).",
        )

    if cache is not None:
        key_lock = cache.lock_for_key(cache_key)
        with key_lock:
            return _perform_get()

    return _perform_get()


def clear_reputation_cache() -> None:
    """Clear the default in-memory reputation cache (primarily for testing)."""
    _DEFAULT_CACHE.clear()
