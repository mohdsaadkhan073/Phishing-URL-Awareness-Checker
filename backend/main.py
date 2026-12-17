"""FastAPI application entry point for the ThreatScan URL awareness backend."""

from contextlib import asynccontextmanager
import os
import re
from typing import Literal, Optional

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.analyzer import (
    AnalyzeRequest,
    AnalyzeResponse,
    ConfigurationError,
    HealthResponse,
    HistoryClearResponse,
    HistoryDeleteResponse,
    HistoryDetailResponse,
    HistoryListResponse,
    MLAssessment,
    URLValidationError,
    build_explanations,
    build_recommendations,
    compute_risk_assessment,
    explain_ml_assessment,
    explain_reputation,
    get_default_config,
    parse_and_validate_url,
    run_detection_rules,
)
from backend.database import (
    DatabaseError,
    build_cache_key,
    clear_history_records,
    compute_config_fingerprint,
    delete_history_record,
    get_history_record,
    get_inflight_lock,
    init_database,
    list_history_records,
    lookup_cached_analysis,
    save_history_record,
    store_cached_analysis,
)
from backend.env_loader import load_project_env
from backend.intelligence import lookup_url_reputation
from backend.ml import MLArtifactError, get_default_classifier

load_project_env()

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
_TRANSIENT_REPUTATION_FAILURE_STATUSES = frozenset(
    {"timeout", "rate_limited", "unavailable", "error"}
)


def _get_allowed_origins() -> list[str]:
    configured = os.getenv("CORS_ORIGINS", "")
    if configured.strip():
        return [origin.strip() for origin in configured.split(",") if origin.strip()]
    return [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]


@asynccontextmanager
async def lifespan(app_instance: FastAPI):
    """Load local environment configuration and initialize SQLite schema at startup."""
    load_project_env()
    try:
        init_database()
    except DatabaseError:
        pass
    yield


app = FastAPI(
    title="ThreatScan",
    description=(
        "Static URL analysis API that extracts URL components and identifies "
        "common heuristic phishing warning signs without visiting submitted URLs."
    ),
    version="0.3.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_get_allowed_origins(),
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Content-Type"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    """Attach defensive HTTP security headers and prevent caching of analyzed URLs."""
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if request.url.path.startswith("/api/analyze") or request.url.path.startswith("/api/history"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Prevent internal stack traces or submitted URL details from leaking to clients."""
    return JSONResponse(
        status_code=500,
        content={"detail": "An unexpected internal error occurred while processing the request."},
    )


@app.get("/api/health", response_model=HealthResponse)
def health_check() -> HealthResponse:
    """Return service health status."""
    return HealthResponse()


@app.post("/api/analyze", response_model=AnalyzeResponse)
def analyze_url(payload: AnalyzeRequest) -> AnalyzeResponse:
    """Validate, parse, and analyze a submitted URL with SQLite 120s caching and history."""
    try:
        config = get_default_config()
    except ConfigurationError as exc:
        raise HTTPException(
            status_code=503,
            detail="Analyzer reference datasets are unavailable or invalid.",
        ) from exc

    try:
        context = parse_and_validate_url(payload.url)
    except URLValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    classifier = None
    model_fingerprint = "unavailable"
    try:
        classifier = get_default_classifier()
        model_fingerprint = f"{classifier.model_name}:{classifier.model_version}:{classifier.feature_schema_version}"
    except MLArtifactError:
        classifier = None

    config_fingerprint = compute_config_fingerprint(config, model_version=model_fingerprint)
    cache_key, url_hash = build_cache_key(
        context,
        include_reputation=payload.include_reputation,
        config_fingerprint=config_fingerprint,
    )

    with get_inflight_lock(cache_key):
        try:
            cached_response = lookup_cached_analysis(cache_key)
        except DatabaseError as exc:
            raise HTTPException(
                status_code=503,
                detail="Analysis cache storage is currently unavailable.",
            ) from exc

        if cached_response is not None:
            try:
                history_id = save_history_record(
                    response=cached_response,
                    ctx=context,
                    config=config,
                    include_reputation=payload.include_reputation,
                )
            except DatabaseError as exc:
                raise HTTPException(
                    status_code=503,
                    detail="Analysis history storage is currently unavailable.",
                ) from exc
            return cached_response.model_copy(update={"history_record_id": history_id})

        findings = run_detection_rules(context, config=config)

        if classifier is not None:
            try:
                ml_pred = classifier.predict(context, config=config)
                ml_assessment = MLAssessment(
                    status="available",
                    prediction=ml_pred.prediction,
                    phishing_likelihood=ml_pred.phishing_likelihood,
                    threshold=ml_pred.threshold,
                    model_name=ml_pred.model_name,
                    model_version=ml_pred.model_version,
                    calibration_method=ml_pred.calibration_method,
                    feature_schema_version=ml_pred.feature_schema_version,
                    message=ml_pred.note,
                )
            except MLArtifactError:
                ml_assessment = MLAssessment(
                    status="unavailable",
                    message=(
                        "Offline ML lexical classifier artifact is unavailable or invalid. "
                        "Deterministic static analysis was completed independently."
                    ),
                )
        else:
            ml_assessment = MLAssessment(
                status="unavailable",
                message=(
                    "Offline ML lexical classifier artifact is unavailable or invalid. "
                    "Deterministic static analysis was completed independently."
                ),
            )

        risk_assessment, per_rule_points = compute_risk_assessment(
            findings=findings,
            ml_assessment=ml_assessment,
        )
        explanations = build_explanations(findings, per_rule_points=per_rule_points)
        ml_explanation = explain_ml_assessment(
            ml_assessment=ml_assessment,
            ml_score_contribution=risk_assessment.ml_score_contribution,
        )
        reputation_lookup = lookup_url_reputation(
            context,
            include_reputation=payload.include_reputation,
            config=config,
        )
        reputation_status = explain_reputation(reputation_lookup)
        recommendations = build_recommendations(
            findings=findings,
            risk_assessment=risk_assessment,
            ml_assessment=ml_assessment,
            reputation=reputation_status,
        )

        fresh_response = AnalyzeResponse(
            url=context.parsed.original_url,
            parsed_url=context.parsed,
            findings=findings,
            total_findings=len(findings),
            analysis_status="completed",
            ml_assessment=ml_assessment,
            risk_assessment=risk_assessment,
            explanations=explanations,
            ml_explanation=ml_explanation,
            recommendations=recommendations,
            reputation=reputation_status,
        )

        should_cache = not (
            payload.include_reputation
            and reputation_status.status in _TRANSIENT_REPUTATION_FAILURE_STATUSES
        )

        try:
            if should_cache:
                cache_meta = store_cached_analysis(
                    cache_key=cache_key,
                    normalized_url_hash=url_hash,
                    include_reputation=payload.include_reputation,
                    model_version=model_fingerprint,
                    config_fingerprint=config_fingerprint,
                    response=fresh_response,
                    ctx=context,
                    config=config,
                )
                fresh_response = fresh_response.model_copy(update={"cache": cache_meta})

            history_id = save_history_record(
                response=fresh_response,
                ctx=context,
                config=config,
                include_reputation=payload.include_reputation,
            )
        except DatabaseError as exc:
            raise HTTPException(
                status_code=503,
                detail="Analysis cache or history storage is currently unavailable.",
            ) from exc

        return fresh_response.model_copy(update={"history_record_id": history_id})


@app.get("/api/history", response_model=HistoryListResponse)
def get_history(
    q: Optional[str] = Query(default=None, max_length=200),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    sort: Literal["desc", "asc"] = Query(default="desc"),
) -> HistoryListResponse:
    """List or search stored URL analysis history records."""
    try:
        return list_history_records(query=q, limit=limit, offset=offset, sort=sort)
    except DatabaseError as exc:
        raise HTTPException(
            status_code=503,
            detail="Analysis history storage is currently unavailable.",
        ) from exc


@app.get("/api/history/search", response_model=HistoryListResponse)
def search_history(
    q: str = Query(..., min_length=1, max_length=200),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    sort: Literal["desc", "asc"] = Query(default="desc"),
) -> HistoryListResponse:
    """Search stored URL analysis history records by safe URL or domain."""
    try:
        return list_history_records(query=q, limit=limit, offset=offset, sort=sort)
    except DatabaseError as exc:
        raise HTTPException(
            status_code=503,
            detail="Analysis history storage is currently unavailable.",
        ) from exc


@app.get("/api/history/{record_id}", response_model=HistoryDetailResponse)
def get_history_detail(record_id: str) -> HistoryDetailResponse:
    """Retrieve a single stored history record and its full original analysis."""
    if not _UUID_RE.match(record_id):
        raise HTTPException(status_code=400, detail="Invalid history record identifier.")
    try:
        detail = get_history_record(record_id)
    except DatabaseError as exc:
        raise HTTPException(
            status_code=503,
            detail="Analysis history storage is currently unavailable.",
        ) from exc
    if detail is None:
        raise HTTPException(status_code=404, detail="History record not found.")
    return detail


@app.delete("/api/history/{record_id}", response_model=HistoryDeleteResponse)
def remove_history_record(record_id: str) -> HistoryDeleteResponse:
    """Delete a single history record without modifying the analysis cache."""
    if not _UUID_RE.match(record_id):
        raise HTTPException(status_code=400, detail="Invalid history record identifier.")
    try:
        deleted = delete_history_record(record_id)
    except DatabaseError as exc:
        raise HTTPException(
            status_code=503,
            detail="Analysis history storage is currently unavailable.",
        ) from exc
    if not deleted:
        raise HTTPException(status_code=404, detail="History record not found.")
    return HistoryDeleteResponse(deleted=True, record_id=record_id)


@app.delete("/api/history", response_model=HistoryClearResponse)
def remove_all_history() -> HistoryClearResponse:
    """Delete all stored history records without modifying the analysis cache."""
    try:
        deleted_count = clear_history_records()
    except DatabaseError as exc:
        raise HTTPException(
            status_code=503,
            detail="Analysis history storage is currently unavailable.",
        ) from exc
    return HistoryClearResponse(deleted_count=deleted_count)
