"""FastAPI application entry point for the Phishing URL Awareness Checker backend."""

import os

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.analyzer import (
    AnalyzeRequest,
    AnalyzeResponse,
    ConfigurationError,
    HealthResponse,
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
from backend.intelligence import lookup_url_reputation
from backend.ml import MLArtifactError, get_default_classifier


def _get_allowed_origins() -> list[str]:
    configured = os.getenv("CORS_ORIGINS", "")
    if configured.strip():
        return [origin.strip() for origin in configured.split(",") if origin.strip()]
    return [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]


app = FastAPI(
    title="Phishing URL Awareness Checker",
    description=(
        "Static URL analysis API that extracts URL components and identifies "
        "common heuristic phishing warning signs without visiting submitted URLs."
    ),
    version="0.2.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_get_allowed_origins(),
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    """Attach defensive HTTP security headers and prevent caching of analyzed URLs."""
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if request.url.path.startswith("/api/analyze"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Prevent internal stack traces or submitted URL details from leaking to clients."""
    return JSONResponse(
        status_code=500,
        content={"detail": "An unexpected internal error occurred while analyzing the URL."},
    )


@app.get("/api/health", response_model=HealthResponse)
def health_check() -> HealthResponse:
    """Return service health status."""
    return HealthResponse()


@app.post("/api/analyze", response_model=AnalyzeResponse)
def analyze_url(payload: AnalyzeRequest) -> AnalyzeResponse:
    """Validate, parse, and analyze a submitted URL statically, with optional VirusTotal lookup.

    When `include_reputation` is true and the URL has no embedded credentials, the
    normalized URL identifier is sent to the VirusTotal v3 `/urls/{id}` lookup endpoint
    (no new scan submission occurs). URLs containing embedded authority credentials skip
    external lookup with `skipped_sensitive_url`.
    """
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

    findings = run_detection_rules(context, config=config)

    try:
        classifier = get_default_classifier()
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

    return AnalyzeResponse(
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
