"""Pydantic data models for the Phase 1 URL Analysis Engine and FastAPI API."""

from typing import Any, Literal, Optional
from pydantic import BaseModel, Field, field_validator


MAX_REQUEST_URL_CHARS = 8192


class AnalyzeRequest(BaseModel):
    """Request payload for URL analysis."""

    url: str = Field(
        ...,
        min_length=1,
        max_length=MAX_REQUEST_URL_CHARS,
        description="The HTTP or HTTPS URL submitted for static analysis.",
    )
    include_reputation: bool = Field(
        default=False,
        description=(
            "Explicit opt-in flag to check external URL reputation via VirusTotal. "
            "When true, the sanitized URL identifier is sent to VirusTotal for a "
            "read-only existing-report lookup (no new scan submission is performed)."
        ),
    )

    @field_validator("url")
    @classmethod
    def reject_empty_string(cls, value: str) -> str:
        """Ensure submitted URL is not empty or whitespace-only."""
        if not value or not value.strip():
            raise ValueError("URL must not be empty or whitespace-only.")
        return value


class ParsedURL(BaseModel):
    """Publicly returned parsed and normalized URL components."""

    original_url: str
    normalized_url: str
    scheme: str
    hostname: str
    ascii_hostname: Optional[str] = None
    unicode_hostname: Optional[str] = None
    registered_domain: Optional[str] = None
    public_suffix: Optional[str] = None
    subdomain: Optional[str] = None
    port: Optional[int] = None
    path: str
    query_parameter_names: list[str] = Field(default_factory=list)
    fragment: Optional[str] = None
    url_length: int
    is_ip_address: bool
    ip_version: Optional[int] = None
    has_credentials: bool
    has_trailing_dot: bool = False


class Finding(BaseModel):
    """Structured warning/contextual finding returned by a detection rule."""

    rule_id: str
    title: str
    category: str
    severity: Literal["info", "low", "medium", "high"]
    description: str
    recommendation: str
    evidence: Optional[dict[str, Any]] = None


class ReputationStats(BaseModel):
    """Aggregated third-party engine verdict counts returned by VirusTotal."""

    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    timeout: int = 0
    total_engines: int = 0


class ReputationStatus(BaseModel):
    """External threat-intelligence lookup status and plain-language explanation."""

    status: Literal[
        "not_requested",
        "not_configured",
        "skipped_sensitive_url",
        "found",
        "not_found",
        "rate_limited",
        "timeout",
        "unavailable",
        "error",
        "not_checked",
    ] = "not_requested"
    provider: Optional[str] = "virustotal"
    checked: bool = False
    cached: bool = False
    stats: Optional[ReputationStats] = None
    last_analysis_date: Optional[int] = None
    last_analysis_utc: Optional[str] = None
    summary: str = (
        "External threat intelligence check was not requested."
    )
    interpretation: str = (
        "Reputation lookup is opt-in to protect potentially sensitive URLs. "
        "Enable external checking only when you consent to sharing the URL identifier."
    )
    message: str = "External reputation lookup was not requested."


class MLAssessment(BaseModel):
    """Advisory offline lexical ML classification output, separate from deterministic rules."""

    status: Literal["available", "unavailable"]
    prediction: Optional[Literal["benign_like", "phishing_like"]] = None
    phishing_likelihood: Optional[float] = Field(
        default=None, ge=0.0, le=1.0, allow_inf_nan=False
    )
    threshold: Optional[float] = Field(
        default=None, ge=0.0, le=1.0, allow_inf_nan=False
    )
    model_name: Optional[str] = None
    model_version: Optional[str] = None
    calibration_method: Optional[str] = None
    feature_schema_version: Optional[str] = None
    message: str


class ScoringGroupContribution(BaseModel):
    """Group-level deterministic score breakdown preventing correlated double-counting."""

    group_id: str
    group_label: str
    raw_points: int
    applied_points: int
    cap: int
    rule_ids: list[str]


class ScoringBasis(BaseModel):
    """Transparent breakdown of how deterministic groups and ML contributed."""

    groups: list[ScoringGroupContribution] = Field(default_factory=list)
    ml_band: str
    explanation: str


class RiskAssessment(BaseModel):
    """Heuristic risk assessment combining deterministic evidence and advisory ML."""

    score: int = Field(..., ge=0, le=100)
    max_score: int = 100
    risk_level: Literal["Low", "Moderate", "High", "Very High"]
    category_label: str
    verdict_label: Optional[str] = None
    headline: Optional[str] = None
    summary: str
    deterministic_score: int = Field(..., ge=0, le=100)
    ml_score_contribution: int = Field(..., ge=0, le=15)
    ml_signal_status: Literal["available", "unavailable", "not_provided"]
    scoring_basis: ScoringBasis
    uncertainty_note: str


class ExplanationItem(BaseModel):
    """User-friendly explanation for an individual static finding."""

    rule_id: str
    title: str
    importance: Literal["info", "low", "medium", "high"]
    what_was_detected: str
    why_suspicious: str
    what_to_be_careful_about: str
    score_contribution: int


class MLExplanation(BaseModel):
    """Separate plain-language explanation of the advisory ML signal."""

    status: Literal["available", "unavailable", "not_provided"]
    signal_band: str
    summary: str
    interpretation: str
    score_contribution: int


class CacheMetadata(BaseModel):
    """Metadata indicating whether an analysis result was freshly computed or cached."""

    status: Literal["hit", "miss"]
    cached_at: str
    expires_at: str
    ttl_seconds: int


class AnalyzeResponse(BaseModel):
    """Structured analysis response for POST /api/analyze."""

    url: str
    parsed_url: ParsedURL
    findings: list[Finding]
    total_findings: int
    analysis_status: Literal["completed"] = "completed"
    ml_assessment: MLAssessment
    risk_assessment: RiskAssessment
    explanations: list[ExplanationItem]
    ml_explanation: MLExplanation
    recommendations: list[str]
    reputation: ReputationStatus
    cache: Optional[CacheMetadata] = None
    history_record_id: Optional[str] = None
    disclaimer: str = (
        "This tool identifies potential URL warning signs using static heuristics "
        "and an advisory offline lexical ML model; it does not guarantee phishing "
        "detection or website safety."
    )


class HistorySummaryItem(BaseModel):
    """Compact privacy-safe summary record returned by history listing endpoints."""

    record_id: str
    created_at_utc: str
    safe_url: str
    safe_normalized_url: str
    scheme: str
    hostname: str
    registered_domain: Optional[str] = None
    risk_score: int = Field(..., ge=0, le=100)
    risk_level: Literal["Low", "Moderate", "High", "Very High"]
    category_label: str
    deterministic_score: int = Field(..., ge=0, le=100)
    ml_status: Literal["available", "unavailable"]
    ml_prediction: Optional[Literal["benign_like", "phishing_like"]] = None
    total_findings: int = Field(..., ge=0)
    reputation_status: str
    cache_status: Literal["hit", "miss"]
    include_reputation: bool


class HistoryListResponse(BaseModel):
    """Paginated SQLite analysis history listing response."""

    items: list[HistorySummaryItem]
    total: int
    limit: int
    offset: int
    query: Optional[str] = None


class HistoryDetailResponse(BaseModel):
    """Full history record response restoring original analysis payload."""

    record: HistorySummaryItem
    analysis: AnalyzeResponse


class HistoryDeleteResponse(BaseModel):
    """Response confirming deletion of a single history record."""

    deleted: bool
    record_id: str


class HistoryClearResponse(BaseModel):
    """Response confirming deletion of all history records."""

    deleted_count: int


class HealthResponse(BaseModel):
    """Health-check response schema."""

    status: Literal["ok"] = "ok"
    application: str = "ThreatScan"
