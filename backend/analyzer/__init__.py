"""Static URL parsing and rule-based detection package."""

from .config import (
    AnalyzerConfig,
    ConfigurationError,
    get_default_config,
    load_analyzer_config,
)
from .models import (
    AnalyzeRequest,
    AnalyzeResponse,
    Finding,
    HealthResponse,
    MLAssessment,
    ParsedURL,
    ReputationStatus,
)
from .rules import DEFAULT_RULES, run_detection_rules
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
    "DEFAULT_RULES",
    "Finding",
    "HealthResponse",
    "MLAssessment",
    "ParsedURL",
    "ReputationStatus",
    "URLAnalysisContext",
    "URLValidationError",
    "extract_registered_domain",
    "get_default_config",
    "load_analyzer_config",
    "parse_and_validate_url",
    "run_detection_rules",
]
