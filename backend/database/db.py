"""SQLite database initialization and connection management for ThreatScan."""

from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path
import sqlite3
from typing import Iterator, Optional

DEFAULT_DB_PATH = Path(__file__).resolve().parents[2] / "data" / "threatscan.db"


class DatabaseError(RuntimeError):
    """Raised when SQLite storage initialization or a query fails."""


def get_db_path() -> Path:
    """Resolve the configured SQLite database file path from `THREATSCAN_DB_PATH`."""
    configured = os.getenv("THREATSCAN_DB_PATH", "").strip()
    if configured:
        return Path(configured)
    return DEFAULT_DB_PATH


@contextmanager
def open_connection(db_path: Optional[Path] = None) -> Iterator[sqlite3.Connection]:
    """Open a short-lived WAL-configured SQLite connection inside a transaction."""
    resolved = db_path if db_path is not None else get_db_path()
    try:
        resolved.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(resolved), timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA synchronous=NORMAL;")
    except sqlite3.Error as exc:
        raise DatabaseError(f"Unable to open SQLite database: {exc}") from exc
    except OSError as exc:
        raise DatabaseError(f"Unable to prepare SQLite database directory: {exc}") from exc

    try:
        yield conn
    finally:
        conn.close()


def init_database(db_path: Optional[Path] = None) -> Path:
    """Create required cache and history tables/indexes if they do not exist."""
    resolved = db_path if db_path is not None else get_db_path()
    schema_sql = """
    CREATE TABLE IF NOT EXISTS analysis_cache (
        cache_key TEXT PRIMARY KEY,
        normalized_url_hash TEXT NOT NULL,
        include_reputation INTEGER NOT NULL,
        model_version TEXT NOT NULL,
        config_fingerprint TEXT NOT NULL,
        response_json TEXT NOT NULL,
        cached_at_epoch REAL NOT NULL,
        expires_at_epoch REAL NOT NULL,
        cached_at_utc TEXT NOT NULL,
        expires_at_utc TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_analysis_cache_expires
        ON analysis_cache (expires_at_epoch);

    CREATE TABLE IF NOT EXISTS analysis_history (
        record_id TEXT PRIMARY KEY,
        created_at_utc TEXT NOT NULL,
        created_at_epoch REAL NOT NULL,
        safe_url TEXT NOT NULL,
        safe_normalized_url TEXT NOT NULL,
        scheme TEXT NOT NULL,
        hostname TEXT NOT NULL,
        registered_domain TEXT,
        risk_score INTEGER NOT NULL,
        risk_level TEXT NOT NULL,
        category_label TEXT NOT NULL,
        deterministic_score INTEGER NOT NULL,
        ml_status TEXT NOT NULL,
        ml_prediction TEXT,
        total_findings INTEGER NOT NULL,
        reputation_status TEXT NOT NULL,
        cache_status TEXT NOT NULL,
        include_reputation INTEGER NOT NULL,
        response_json TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_analysis_history_created
        ON analysis_history (created_at_epoch DESC);

    CREATE INDEX IF NOT EXISTS idx_analysis_history_hostname
        ON analysis_history (hostname);

    CREATE INDEX IF NOT EXISTS idx_analysis_history_domain
        ON analysis_history (registered_domain);
    """
    with open_connection(resolved) as conn:
        try:
            conn.executescript(schema_sql)
        except sqlite3.Error as exc:
            raise DatabaseError(f"Failed to initialize SQLite schema: {exc}") from exc
    return resolved
