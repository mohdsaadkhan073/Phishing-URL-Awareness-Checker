"""Externalized configuration and validated reference-data loader for static rules.

Design principles:
- Keep maintainable reference lists outside detection algorithm code.
- Validate loaded JSON files strictly and raise `ConfigurationError` if a file
  is missing, unreadable, malformed JSON, or fails schema validation.
- Never silently replace missing or corrupt datasets with fabricated fallback data.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
import json
from pathlib import Path
from typing import Any


DEFAULT_DATA_DIR = Path(__file__).resolve().parent / "data"


class ConfigurationError(RuntimeError):
    """Raised when required analyzer reference data is missing or invalid."""


@dataclass(frozen=True)
class AnalyzerConfig:
    """Configurable thresholds and validated reference datasets for static rules."""

    unusually_long_threshold: int = 75
    extremely_long_threshold: int = 150
    multiple_subdomain_threshold: int = 2
    excessive_subdomain_threshold: int = 3
    hostname_lure_threshold: int = 2
    brand_references: dict[str, frozenset[str]] = field(default_factory=dict)
    url_shorteners: frozenset[str] = field(default_factory=frozenset)
    unusual_tlds: frozenset[str] = field(default_factory=frozenset)
    security_lure_tokens: frozenset[str] = field(default_factory=frozenset)
    path_context_keywords: frozenset[str] = field(default_factory=frozenset)
    redirect_param_names: frozenset[str] = field(default_factory=frozenset)
    sensitive_param_names: frozenset[str] = field(default_factory=frozenset)


def _read_json_object(file_path: Path) -> dict[str, Any]:
    if not file_path.is_file():
        raise ConfigurationError(f"Required configuration dataset not found: {file_path}")
    try:
        raw_text = file_path.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigurationError(
            f"Failed to load JSON configuration dataset '{file_path}': {exc}"
        ) from exc
    if not isinstance(data, dict):
        raise ConfigurationError(
            f"Configuration dataset '{file_path}' must contain a top-level JSON object."
        )
    return data


def _validate_string_list(
    payload: dict[str, Any], key: str, file_path: Path
) -> frozenset[str]:
    value = payload.get(key)
    if not isinstance(value, list) or not all(
        isinstance(item, str) and item.strip() for item in value
    ):
        raise ConfigurationError(
            f"Key '{key}' in '{file_path}' must be a list of non-empty strings."
        )
    return frozenset(item.strip().lower() for item in value)


def _validate_brand_map(payload: dict[str, Any], file_path: Path) -> dict[str, frozenset[str]]:
    brands_raw = payload.get("brands")
    if not isinstance(brands_raw, dict):
        raise ConfigurationError(
            f"Key 'brands' in '{file_path}' must be a JSON object mapping brand names to domain lists."
        )
    validated: dict[str, frozenset[str]] = {}
    for brand, domains in brands_raw.items():
        if not isinstance(brand, str) or not brand.strip():
            raise ConfigurationError(
                f"Brand keys in '{file_path}' must be non-empty strings."
            )
        if not isinstance(domains, list) or not domains or not all(
            isinstance(d, str) and d.strip() for d in domains
        ):
            raise ConfigurationError(
                f"Brand '{brand}' in '{file_path}' must map to a non-empty list of domain strings."
            )
        validated[brand.strip().lower()] = frozenset(d.strip().lower() for d in domains)
    return validated


def load_analyzer_config(data_dir: Path | None = None) -> AnalyzerConfig:
    """Load and validate all reference datasets from `data_dir` without silent fallbacks."""
    resolved_dir = data_dir if data_dir is not None else DEFAULT_DATA_DIR

    brand_file = resolved_dir / "brand_references.json"
    shortener_file = resolved_dir / "url_shorteners.json"
    tld_file = resolved_dir / "unusual_tlds.json"
    patterns_file = resolved_dir / "suspicious_patterns.json"

    brand_payload = _read_json_object(brand_file)
    shortener_payload = _read_json_object(shortener_file)
    tld_payload = _read_json_object(tld_file)
    patterns_payload = _read_json_object(patterns_file)

    return AnalyzerConfig(
        brand_references=_validate_brand_map(brand_payload, brand_file),
        url_shorteners=_validate_string_list(shortener_payload, "domains", shortener_file),
        unusual_tlds=_validate_string_list(tld_payload, "tlds", tld_file),
        security_lure_tokens=_validate_string_list(
            patterns_payload, "security_lure_tokens", patterns_file
        ),
        path_context_keywords=_validate_string_list(
            patterns_payload, "path_context_keywords", patterns_file
        ),
        redirect_param_names=_validate_string_list(
            patterns_payload, "redirect_param_names", patterns_file
        ),
        sensitive_param_names=_validate_string_list(
            patterns_payload, "sensitive_param_names", patterns_file
        ),
    )


@lru_cache(maxsize=1)
def get_default_config() -> AnalyzerConfig:
    """Return cached default `AnalyzerConfig` loaded from packaged data files."""
    return load_analyzer_config()
