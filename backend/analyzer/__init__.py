"""Static URL parsing and rule-based detection package."""

from .config import (
    AnalyzerConfig,
    ConfigurationError,
    get_default_config,
    load_analyzer_config,
)
from .explanations import (
    EXPLANATION_BUILDERS,
    build_explanations,
    build_recommendations,
    explain_ml_assessment,
    explain_reputation,
)
from .models import (
    AnalyzeRequest,
    AnalyzeResponse,
    ExplanationItem,
    Finding,
    HealthResponse,
    MLAssessment,
    MLExplanation,
    ParsedURL,
    ReputationStats,
    ReputationStatus,
    RiskAssessment,
    ScoringBasis,
    ScoringGroupContribution,
)
from .rules import DEFAULT_RULES, run_detection_rules
from .scorer import (
    DEFAULT_GROUP_CAPS,
    DEFAULT_RULE_WEIGHTS,
    MAX_RISK_SCORE,
    ScoringConfig,
    classify_risk_score,
    compute_risk_assessment,
)
from .url_parser import (
    URLAnalysisContext,
    URLValidationError,
    extract_registered_domain,
    parse_and_validate_url,
)

__all__ = [
    "AnalyzeRequest",
    "AnalyzeResponse",
    "AnalyzerConfig",
    "ConfigurationError",
    "DEFAULT_GROUP_CAPS",
    "DEFAULT_RULES",
    "DEFAULT_RULE_WEIGHTS",
    "EXPLANATION_BUILDERS",
    "ExplanationItem",
    "Finding",
    "HealthResponse",
    "MAX_RISK_SCORE",
    "MLAssessment",
    "MLExplanation",
    "ParsedURL",
    "ReputationStats",
    "ReputationStatus",
    "RiskAssessment",
    "ScoringBasis",
    "ScoringConfig",
    "ScoringGroupContribution",
    "URLAnalysisContext",
    "URLValidationError",
    "build_explanations",
    "build_recommendations",
    "classify_risk_score",
    "compute_risk_assessment",
    "explain_ml_assessment",
    "explain_reputation",
    "extract_registered_domain",
    "get_default_config",
    "load_analyzer_config",
    "parse_and_validate_url",
    "run_detection_rules",
]
