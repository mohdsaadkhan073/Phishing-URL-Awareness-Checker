"""SQLite-backed URL analysis history service for ThreatScan."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sqlite3
import time
from typing import Callable, Literal, Optional
import uuid

from backend.analyzer.config import AnalyzerConfig
from backend.analyzer.models import (
    AnalyzeResponse,
    HistoryDetailResponse,
    HistoryListResponse,
    HistorySummaryItem,
)
from backend.analyzer.url_parser import URLAnalysisContext
from backend.database.db import DatabaseError, init_database, open_connection
from backend.database.privacy import sanitize_response_for_storage


def _escape_like(term: str) -> str:
    """Escape SQL LIKE wildcard characters safely."""
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _row_to_summary(row: sqlite3.Row) -> HistorySummaryItem:
    return HistorySummaryItem(
        record_id=row["record_id"],
        created_at_utc=row["created_at_utc"],
        safe_url=row["safe_url"],
        safe_normalized_url=row["safe_normalized_url"],
        scheme=row["scheme"],
        hostname=row["hostname"],
        registered_domain=row["registered_domain"],
        risk_score=int(row["risk_score"]),
        risk_level=row["risk_level"],
        category_label=row["category_label"],
        deterministic_score=int(row["deterministic_score"]),
        ml_status=row["ml_status"],
        ml_prediction=row["ml_prediction"],
        total_findings=int(row["total_findings"]),
        reputation_status=row["reputation_status"],
        cache_status=row["cache_status"],
        include_reputation=bool(row["include_reputation"]),
    )


def save_history_record(
    *,
    response: AnalyzeResponse,
    ctx: URLAnalysisContext,
    config: AnalyzerConfig,
    include_reputation: bool,
    db_path: Optional[Path] = None,
    now_fn: Callable[[], float] = time.time,
) -> str:
    """Persist a privacy-sanitized completed analysis record into SQLite history."""
    if response.analysis_status != "completed":
        raise ValueError("Only completed analyses may be saved to history.")

    init_database(db_path)
    record_id = str(uuid.uuid4())
    now = now_fn()
    created_at_utc = datetime.fromtimestamp(now, tz=timezone.utc).isoformat()
    cache_status = response.cache.status if response.cache is not None else "miss"

    safe_url, safe_normalized, safe_response = sanitize_response_for_storage(
        response, ctx, config=config
    )
    stored_response = safe_response.model_copy(update={"history_record_id": record_id})

    with open_connection(db_path) as conn:
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                INSERT INTO analysis_history (
                    record_id,
                    created_at_utc,
                    created_at_epoch,
                    safe_url,
                    safe_normalized_url,
                    scheme,
                    hostname,
                    registered_domain,
                    risk_score,
                    risk_level,
                    category_label,
                    deterministic_score,
                    ml_status,
                    ml_prediction,
                    total_findings,
                    reputation_status,
                    cache_status,
                    include_reputation,
                    response_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    record_id,
                    created_at_utc,
                    now,
                    safe_url,
                    safe_normalized,
                    ctx.parsed.scheme,
                    ctx.parsed.hostname,
                    ctx.parsed.registered_domain,
                    response.risk_assessment.score,
                    response.risk_assessment.risk_level,
                    response.risk_assessment.category_label,
                    response.risk_assessment.deterministic_score,
                    response.ml_assessment.status,
                    response.ml_assessment.prediction,
                    response.total_findings,
                    response.reputation.status,
                    cache_status,
                    1 if include_reputation else 0,
                    stored_response.model_dump_json(),
                ),
            )
            conn.execute("COMMIT;")
        except sqlite3.Error as exc:
            try:
                conn.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            raise DatabaseError(f"Failed to save analysis history record: {exc}") from exc

    return record_id


def list_history_records(
    *,
    query: Optional[str] = None,
    limit: int = 20,
    offset: int = 0,
    sort: Literal["desc", "asc"] = "desc",
    db_path: Optional[Path] = None,
) -> HistoryListResponse:
    """List or search history records with parameterized filtering and pagination."""
    init_database(db_path)

    trimmed = query.strip() if query else None
    where_clause = ""
    params: list[object] = []
    if trimmed:
        pattern = f"%{_escape_like(trimmed)}%"
        where_clause = (
            "WHERE safe_url LIKE ? ESCAPE '\\' "
            "OR safe_normalized_url LIKE ? ESCAPE '\\' "
            "OR hostname LIKE ? ESCAPE '\\' "
            "OR COALESCE(registered_domain, '') LIKE ? ESCAPE '\\'"
        )
        params.extend([pattern, pattern, pattern, pattern])

    order_sql = "DESC" if sort == "desc" else "ASC"

    with open_connection(db_path) as conn:
        try:
            count_row = conn.execute(
                f"SELECT COUNT(*) AS cnt FROM analysis_history {where_clause};",
                tuple(params),
            ).fetchone()
            total = int(count_row["cnt"]) if count_row is not None else 0

            rows = conn.execute(
                f"""
                SELECT record_id, created_at_utc, safe_url, safe_normalized_url,
                       scheme, hostname, registered_domain, risk_score, risk_level,
                       category_label, deterministic_score, ml_status, ml_prediction,
                       total_findings, reputation_status, cache_status, include_reputation
                FROM analysis_history
                {where_clause}
                ORDER BY created_at_epoch {order_sql}, rowid {order_sql}
                LIMIT ? OFFSET ?;
                """,
                tuple(params + [limit, offset]),
            ).fetchall()
        except sqlite3.Error as exc:
            raise DatabaseError(f"Failed to query analysis history: {exc}") from exc

    return HistoryListResponse(
        items=[_row_to_summary(row) for row in rows],
        total=total,
        limit=limit,
        offset=offset,
        query=trimmed,
    )


def get_history_record(
    record_id: str, *, db_path: Optional[Path] = None
) -> Optional[HistoryDetailResponse]:
    """Retrieve a single history summary and its full stored `AnalyzeResponse`."""
    init_database(db_path)
    with open_connection(db_path) as conn:
        try:
            row = conn.execute(
                """
                SELECT record_id, created_at_utc, safe_url, safe_normalized_url,
                       scheme, hostname, registered_domain, risk_score, risk_level,
                       category_label, deterministic_score, ml_status, ml_prediction,
                       total_findings, reputation_status, cache_status, include_reputation,
                       response_json
                FROM analysis_history
                WHERE record_id = ?;
                """,
                (record_id,),
            ).fetchone()
        except sqlite3.Error as exc:
            raise DatabaseError(f"Failed to retrieve history record: {exc}") from exc

    if row is None:
        return None

    try:
        analysis = AnalyzeResponse.model_validate_json(row["response_json"])
    except Exception as exc:
        raise DatabaseError(f"Stored history record payload is invalid: {exc}") from exc

    return HistoryDetailResponse(record=_row_to_summary(row), analysis=analysis)


def delete_history_record(record_id: str, *, db_path: Optional[Path] = None) -> bool:
    """Delete a single history record without affecting `analysis_cache`."""
    init_database(db_path)
    with open_connection(db_path) as conn:
        try:
            conn.execute("BEGIN IMMEDIATE;")
            cur = conn.execute(
                "DELETE FROM analysis_history WHERE record_id = ?;",
                (record_id,),
            )
            conn.execute("COMMIT;")
            return cur.rowcount > 0
        except sqlite3.Error as exc:
            try:
                conn.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            raise DatabaseError(f"Failed to delete history record: {exc}") from exc


def clear_history_records(*, db_path: Optional[Path] = None) -> int:
    """Delete all history records without invalidating `analysis_cache`."""
    init_database(db_path)
    with open_connection(db_path) as conn:
        try:
            conn.execute("BEGIN IMMEDIATE;")
            cur = conn.execute("DELETE FROM analysis_history;")
            conn.execute("COMMIT;")
            return cur.rowcount if cur.rowcount >= 0 else 0
        except sqlite3.Error as exc:
            try:
                conn.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            raise DatabaseError(f"Failed to clear analysis history: {exc}") from exc
