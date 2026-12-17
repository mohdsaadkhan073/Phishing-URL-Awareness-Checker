"""SQLite-backed two-minute URL analysis cache service for ThreatScan."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import threading
import time
from typing import Callable, Optional

from backend.analyzer.config import AnalyzerConfig
from backend.analyzer.models import AnalyzeResponse, CacheMetadata
from backend.analyzer.url_parser import URLAnalysisContext
from backend.database.db import DatabaseError, init_database, open_connection
from backend.database.privacy import sanitize_response_for_storage

DEFAULT_CACHE_TTL_SECONDS = 120


def get_cache_ttl_seconds() -> int:
    """Read configured `CACHE_TTL_SECONDS` (default 120s)."""
    raw = os.getenv("CACHE_TTL_SECONDS", "").strip()
    if not raw:
        return DEFAULT_CACHE_TTL_SECONDS
    try:
        value = int(raw)
    except ValueError as exc:
        raise DatabaseError("CACHE_TTL_SECONDS must be a positive integer.") from exc
    if value < 1:
        raise DatabaseError("CACHE_TTL_SECONDS must be >= 1.")
    return value


def compute_config_fingerprint(
    config: AnalyzerConfig,
    model_version: str = "unavailable",
) -> str:
    """Compute a deterministic digest of active analyzer config + ML version."""
    payload = {
        "analysis_engine_version": "1.3.1",
        "unusually_long_threshold": config.unusually_long_threshold,
        "extremely_long_threshold": config.extremely_long_threshold,
        "multiple_subdomain_threshold": config.multiple_subdomain_threshold,
        "excessive_subdomain_threshold": config.excessive_subdomain_threshold,
        "hostname_lure_threshold": config.hostname_lure_threshold,
        "brands": {k: sorted(v) for k, v in sorted(config.brand_references.items())},
        "shorteners": sorted(config.url_shorteners),
        "tlds": sorted(config.unusual_tlds),
        "lure_tokens": sorted(config.security_lure_tokens),
        "path_keywords": sorted(config.path_context_keywords),
        "redirect_params": sorted(config.redirect_param_names),
        "sensitive_params": sorted(config.sensitive_param_names),
        "model_version": model_version,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _normalized_url_hash(ctx: URLAnalysisContext) -> str:
    """Hash canonical URL structure (without exposing raw secrets in cache keys)."""
    canonical_components = {
        "scheme": ctx.parsed.scheme,
        "userinfo_digest": (
            hashlib.sha256(ctx.raw_userinfo.encode("utf-8")).hexdigest()
            if ctx.raw_userinfo is not None
            else None
        ),
        "hostname": ctx.parsed.hostname,
        "has_trailing_dot": ctx.parsed.has_trailing_dot,
        "dot_before_fragment": bool(
            ctx.parsed.fragment is not None
            and re.match(r"^https?://[^/?#]+\.#", ctx.parsed.original_url, re.IGNORECASE)
        ),
        "port": ctx.parsed.port,
        "path": ctx.parsed.path,
        "raw_query": ctx.raw_query,
        "fragment": ctx.parsed.fragment,
    }
    encoded = json.dumps(canonical_components, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def build_cache_key(
    ctx: URLAnalysisContext,
    *,
    include_reputation: bool,
    config_fingerprint: str,
) -> tuple[str, str]:
    """Return `(cache_key, normalized_url_hash)` incorporating all sensitivity factors."""
    url_hash = _normalized_url_hash(ctx)
    key_material = json.dumps(
        {
            "url_hash": url_hash,
            "include_reputation": bool(include_reputation),
            "config_fingerprint": config_fingerprint,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(key_material).hexdigest(), url_hash


@dataclass
class _KeyLockRegistry:
    """Per-cache-key mutexes preventing duplicate simultaneous analysis of the same URL."""

    _guard: threading.Lock
    _locks: dict[str, threading.Lock]

    def __init__(self) -> None:
        self._guard = threading.Lock()
        self._locks = {}

    def for_key(self, key: str) -> threading.Lock:
        with self._guard:
            lock = self._locks.get(key)
            if lock is None:
                lock = threading.Lock()
                if len(self._locks) > 1024:
                    self._locks = {k: v for k, v in self._locks.items() if v.locked()}
                self._locks[key] = lock
            return lock


_KEY_LOCKS = _KeyLockRegistry()


def get_inflight_lock(cache_key: str) -> threading.Lock:
    """Acquire mutex lock for concurrent deduplication of identical cache keys."""
    return _KEY_LOCKS.for_key(cache_key)


def _format_utc(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()


def lookup_cached_analysis(
    cache_key: str,
    *,
    db_path: Optional[Path] = None,
    now_fn: Callable[[], float] = time.time,
) -> Optional[AnalyzeResponse]:
    """Fetch a valid, non-expired cached `AnalyzeResponse` with `cache.status='hit'`."""
    init_database(db_path)
    now = now_fn()

    with open_connection(db_path) as conn:
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute("DELETE FROM analysis_cache WHERE expires_at_epoch <= ?;", (now,))
            row = conn.execute(
                """
                SELECT response_json, cached_at_utc, expires_at_utc, cached_at_epoch, expires_at_epoch
                FROM analysis_cache
                WHERE cache_key = ? AND expires_at_epoch > ?;
                """,
                (cache_key, now),
            ).fetchone()
            conn.execute("COMMIT;")
        except sqlite3.Error as exc:
            try:
                conn.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            raise DatabaseError(f"Failed to read analysis cache: {exc}") from exc

    if row is None:
        return None

    try:
        stored = AnalyzeResponse.model_validate_json(row["response_json"])
    except Exception as exc:
        # Remove corrupt row cleanly so fresh analysis can proceed rather than crashing.
        with open_connection(db_path) as conn:
            conn.execute("DELETE FROM analysis_cache WHERE cache_key = ?;", (cache_key,))
        raise DatabaseError(f"Stored cache record is invalid JSON: {exc}") from exc

    ttl_seconds = max(1, round(float(row["expires_at_epoch"]) - float(row["cached_at_epoch"])))
    return stored.model_copy(
        update={
            "cache": CacheMetadata(
                status="hit",
                cached_at=row["cached_at_utc"],
                expires_at=row["expires_at_utc"],
                ttl_seconds=ttl_seconds,
            )
        }
    )


def store_cached_analysis(
    *,
    cache_key: str,
    normalized_url_hash: str,
    include_reputation: bool,
    model_version: str,
    config_fingerprint: str,
    response: AnalyzeResponse,
    ctx: URLAnalysisContext,
    config: AnalyzerConfig,
    ttl_seconds: Optional[int] = None,
    db_path: Optional[Path] = None,
    now_fn: Callable[[], float] = time.time,
) -> CacheMetadata:
    """Persist a completed, privacy-redacted analysis response to SQLite cache."""
    if response.analysis_status != "completed":
        raise ValueError("Refusing to cache incomplete analysis response.")

    init_database(db_path)
    effective_ttl = ttl_seconds if ttl_seconds is not None else get_cache_ttl_seconds()
    now = now_fn()
    expires = now + effective_ttl
    cached_at_utc = _format_utc(now)
    expires_at_utc = _format_utc(expires)

    _, _, safe_response = sanitize_response_for_storage(response, ctx, config=config)
    payload_for_storage = safe_response.model_copy(
        update={
            "history_record_id": None,
            "cache": CacheMetadata(
                status="miss",
                cached_at=cached_at_utc,
                expires_at=expires_at_utc,
                ttl_seconds=effective_ttl,
            ),
        }
    ).model_dump_json()

    with open_connection(db_path) as conn:
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute("DELETE FROM analysis_cache WHERE expires_at_epoch <= ?;", (now,))
            conn.execute(
                """
                INSERT INTO analysis_cache (
                    cache_key,
                    normalized_url_hash,
                    include_reputation,
                    model_version,
                    config_fingerprint,
                    response_json,
                    cached_at_epoch,
                    expires_at_epoch,
                    cached_at_utc,
                    expires_at_utc
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    response_json = excluded.response_json,
                    cached_at_epoch = excluded.cached_at_epoch,
                    expires_at_epoch = excluded.expires_at_epoch,
                    cached_at_utc = excluded.cached_at_utc,
                    expires_at_utc = excluded.expires_at_utc;
                """,
                (
                    cache_key,
                    normalized_url_hash,
                    1 if include_reputation else 0,
                    model_version,
                    config_fingerprint,
                    payload_for_storage,
                    now,
                    expires,
                    cached_at_utc,
                    expires_at_utc,
                ),
            )
            conn.execute("COMMIT;")
        except sqlite3.Error as exc:
            try:
                conn.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            raise DatabaseError(f"Failed to write analysis cache: {exc}") from exc

    return CacheMetadata(
        status="miss",
        cached_at=cached_at_utc,
        expires_at=expires_at_utc,
        ttl_seconds=effective_ttl,
    )
