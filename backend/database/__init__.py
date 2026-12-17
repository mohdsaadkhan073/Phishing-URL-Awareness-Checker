"""SQLite persistence package for ThreatScan analysis caching and history."""

from .cache_service import (
    DEFAULT_CACHE_TTL_SECONDS,
    build_cache_key,
    compute_config_fingerprint,
    get_cache_ttl_seconds,
    get_inflight_lock,
    lookup_cached_analysis,
    store_cached_analysis,
)
from .db import DEFAULT_DB_PATH, DatabaseError, get_db_path, init_database, open_connection
from .history_service import (
    clear_history_records,
    delete_history_record,
    get_history_record,
    list_history_records,
    save_history_record,
)
from .privacy import REDACTED_VALUE, redact_url_for_storage, sanitize_response_for_storage

__all__ = [
    "DEFAULT_CACHE_TTL_SECONDS",
    "DEFAULT_DB_PATH",
    "DatabaseError",
    "REDACTED_VALUE",
    "build_cache_key",
    "clear_history_records",
    "compute_config_fingerprint",
    "delete_history_record",
    "get_cache_ttl_seconds",
    "get_db_path",
    "get_history_record",
    "get_inflight_lock",
    "init_database",
    "list_history_records",
    "lookup_cached_analysis",
    "open_connection",
    "redact_url_for_storage",
    "sanitize_response_for_storage",
    "save_history_record",
    "store_cached_analysis",
]
