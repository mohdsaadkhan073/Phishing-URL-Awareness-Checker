"""External threat-intelligence integration package."""

from .reputation import (
    ReputationCache,
    ReputationLookupResult,
    ReputationState,
    ReputationStatsResult,
    clear_reputation_cache,
    generate_virustotal_url_id,
    get_virustotal_api_key,
    lookup_url_reputation,
)

__all__ = [
    "ReputationCache",
    "ReputationLookupResult",
    "ReputationState",
    "ReputationStatsResult",
    "clear_reputation_cache",
    "generate_virustotal_url_id",
    "get_virustotal_api_key",
    "lookup_url_reputation",
]
