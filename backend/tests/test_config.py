"""Tests for externalized analyzer configuration and dataset validation."""

import json
from fastapi.testclient import TestClient
import pytest

from backend.analyzer.config import (
    ConfigurationError,
    get_default_config,
    load_analyzer_config,
)
from backend.main import app


def test_default_config_loads_external_datasets():
    config = load_analyzer_config()
    assert "paypal" in config.brand_references
    assert "bit.ly" in config.url_shorteners
    assert "xyz" in config.unusual_tlds
    assert "login" in config.security_lure_tokens
    assert "redirect" in config.redirect_param_names
    assert "password" in config.sensitive_param_names


def test_missing_dataset_raises_configuration_error(tmp_path):
    (tmp_path / "url_shorteners.json").write_text(
        json.dumps({"domains": ["bit.ly"]}), encoding="utf-8"
    )
    with pytest.raises(ConfigurationError, match="not found"):
        load_analyzer_config(data_dir=tmp_path)


def test_malformed_json_raises_configuration_error(tmp_path):
    for name in (
        "brand_references.json",
        "url_shorteners.json",
        "unusual_tlds.json",
        "suspicious_patterns.json",
    ):
        (tmp_path / name).write_text("{bad json", encoding="utf-8")

    with pytest.raises(ConfigurationError, match="Failed to load JSON"):
        load_analyzer_config(data_dir=tmp_path)


def test_invalid_schema_raises_configuration_error(tmp_path):
    (tmp_path / "brand_references.json").write_text(
        json.dumps({"brands": {"acme": []}}), encoding="utf-8"
    )
    (tmp_path / "url_shorteners.json").write_text(
        json.dumps({"domains": ["bit.ly"]}), encoding="utf-8"
    )
    (tmp_path / "unusual_tlds.json").write_text(
        json.dumps({"tlds": ["xyz"]}), encoding="utf-8"
    )
    (tmp_path / "suspicious_patterns.json").write_text(
        json.dumps(
            {
                "security_lure_tokens": ["login"],
                "path_context_keywords": ["login"],
                "redirect_param_names": ["next"],
                "sensitive_param_names": ["otp"],
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(ConfigurationError, match="non-empty list"):
        load_analyzer_config(data_dir=tmp_path)


def test_api_returns_503_when_config_unavailable(monkeypatch):
    def _broken_config():
        raise ConfigurationError("Dataset missing")

    monkeypatch.setattr("backend.main.get_default_config", _broken_config)
    client = TestClient(app)
    resp = client.post("/api/analyze", json={"url": "https://example.com"})
    assert resp.status_code == 503
    assert "unavailable" in resp.json()["detail"].lower()
    get_default_config.cache_clear()
