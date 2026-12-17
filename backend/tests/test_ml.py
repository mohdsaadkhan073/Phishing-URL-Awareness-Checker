"""Unit and integration tests for lexical ML feature extraction, offline inference, and hybrid API."""

import json
import math
from pathlib import Path
import shutil

from fastapi.testclient import TestClient
import pytest

from backend.analyzer.url_parser import URLValidationError, parse_and_validate_url
from backend.main import app
from backend.ml import (
    FEATURE_NAMES,
    FEATURE_SCHEMA_VERSION,
    MLArtifactError,
    OfflinePhishingClassifier,
    extract_feature_dict,
    extract_feature_vector,
    extract_features_from_url,
    get_default_classifier,
    shannon_entropy,
)


class TestFeatureExtraction:
    """Feature extraction correctness, bias-resistance, and schema consistency."""

    def test_schema_consistency(self):
        ctx = parse_and_validate_url("https://sub.example.com:8443/path/to/page?q=1#frag")
        fdict = extract_feature_dict(ctx)
        fvec = extract_feature_vector(ctx)
        assert list(fdict.keys()) == list(FEATURE_NAMES)
        assert len(fvec) == len(FEATURE_NAMES) == 34
        assert all(isinstance(v, float) for v in fvec)

    def test_shannon_entropy_mathematical_correctness(self):
        assert shannon_entropy("") == 0.0
        assert shannon_entropy("aaaa") == 0.0
        assert math.isclose(shannon_entropy("ab"), 1.0, rel_tol=1e-6)
        assert math.isclose(shannon_entropy("abcd"), 2.0, rel_tol=1e-6)

    def test_www_and_scheme_invariance(self):
        f_www = extract_features_from_url("https://www.wikipedia.org/wiki/Python")
        f_bare = extract_features_from_url("https://wikipedia.org/wiki/Python")
        assert f_www == f_bare

        f_http = extract_features_from_url("http://example.org/docs/guide")
        f_https = extract_features_from_url("https://example.org/docs/guide")
        assert f_http == f_https

    def test_diverse_structural_features_extracted(self):
        ctx = parse_and_validate_url(
            "http://user:pass@xn--pple-43d.example.com:8080/a/b?next=https://other.test&raw=%2520"
        )
        feats = extract_feature_dict(ctx)
        assert feats["has_credentials"] == 1.0
        assert feats["has_punycode"] == 1.0
        assert feats["has_non_default_port"] == 1.0
        assert feats["path_segment_count"] == 2.0
        assert feats["query_param_count"] == 2.0
        assert feats["has_external_url_in_query"] == 1.0
        assert feats["has_double_encoding_or_opaque_query"] == 1.0

    def test_ip_and_mixed_script_indicators(self):
        ip_feats = extract_feature_dict(parse_and_validate_url("http://192.168.1.1/login"))
        assert ip_feats["is_ip_address"] == 1.0

        homograph_feats = extract_feature_dict(parse_and_validate_url("https://\u0430pple.com"))
        assert homograph_feats["has_punycode"] == 1.0
        assert homograph_feats["has_mixed_script"] == 1.0

    @pytest.mark.parametrize(
        "bad_url",
        ["", "javascript:alert(1)", "file:///etc/passwd", "https://example.com/%ZZ"],
    )
    def test_malformed_urls_rejected_safely(self, bad_url):
        with pytest.raises(URLValidationError):
            extract_features_from_url(bad_url)


class TestOfflineClassifierLoadingAndInference:
    """Artifact validation, error handling, offline inference, and reproducibility."""

    def test_default_model_loads_and_predicts_reproducibly(self):
        clf = get_default_classifier()
        assert clf.feature_schema_version == FEATURE_SCHEMA_VERSION

        ctx_clean = parse_and_validate_url("https://www.wikipedia.org")
        ctx_susp = parse_and_validate_url(
            "http://paypal-login.security-check.example.com/verify-account"
        )
        pred1 = clf.predict(ctx_clean)
        pred2 = clf.predict(ctx_clean)
        assert pred1 == pred2
        assert pred1.prediction == "benign_like"
        assert 0.0 <= pred1.phishing_likelihood < pred1.threshold

        pred_susp = clf.predict(ctx_susp)
        assert pred_susp.prediction == "phishing_like"
        assert pred_susp.phishing_likelihood >= pred_susp.threshold

    def test_legitimate_auth_url_not_misclassified_by_path_shortcut(self):
        clf = get_default_classifier()
        for url in (
            "https://github.com/login",
            "https://example.com:8443/login?next=dashboard",
            "https://sub.service.gov.uk",
        ):
            pred = clf.predict(parse_and_validate_url(url))
            assert pred.prediction == "benign_like"

    def test_missing_artifact_raises_ml_artifact_error(self, tmp_path):
        with pytest.raises(MLArtifactError, match="not found"):
            OfflinePhishingClassifier.from_directory(model_dir=tmp_path)

    def test_corrupted_sha256_or_schema_mismatch_raises(self, tmp_path):
        src_dir = Path("backend/ml/model")
        shutil.copy(src_dir / "model_metadata.json", tmp_path / "model_metadata.json")
        shutil.copy(src_dir / "phishing_classifier.joblib", tmp_path / "phishing_classifier.joblib")

        # Tamper with artifact bytes -> SHA-256 verification must reject it
        (tmp_path / "phishing_classifier.joblib").write_bytes(b"corrupted-bytes")
        with pytest.raises(MLArtifactError, match="SHA-256"):
            OfflinePhishingClassifier.from_directory(model_dir=tmp_path)

        # Restore artifact and tamper with schema version -> schema mismatch must reject it
        shutil.copy(src_dir / "phishing_classifier.joblib", tmp_path / "phishing_classifier.joblib")
        meta = json.loads((tmp_path / "model_metadata.json").read_text(encoding="utf-8"))
        meta["feature_schema_version"] = "0.0.1-mismatch"
        (tmp_path / "model_metadata.json").write_text(json.dumps(meta), encoding="utf-8")
        with pytest.raises(MLArtifactError, match="schema version mismatch"):
            OfflinePhishingClassifier.from_directory(model_dir=tmp_path)


class TestHybridAPIIntegration:
    """Ensure /api/analyze combines deterministic and ML outputs cleanly and safely."""

    def test_api_returns_both_deterministic_and_ml_assessment(self):
        client = TestClient(app)
        resp = client.post(
            "/api/analyze",
            json={"url": "http://paypal-login.security-check.example.com/verify-account"},
        )
        assert resp.status_code == 200
        data = resp.json()

        rule_ids = {f["rule_id"] for f in data["findings"]}
        assert "POTENTIAL_BRAND_IMPERSONATION" in rule_ids
        assert "INSECURE_HTTP_SCHEME" in rule_ids
        assert data["ml_assessment"]["status"] == "available"
        assert data["ml_assessment"]["prediction"] == "phishing_like"
        assert data["ml_assessment"]["feature_schema_version"] == FEATURE_SCHEMA_VERSION
        assert data["reputation"]["status"] == "not_requested"

    def test_api_preserves_deterministic_analysis_when_ml_unavailable(self, monkeypatch):
        def _broken_classifier():
            raise MLArtifactError("Simulated missing model")

        monkeypatch.setattr("backend.main.get_default_classifier", _broken_classifier)
        client = TestClient(app)
        resp = client.post(
            "/api/analyze",
            json={"url": "http://192.168.1.1/login"},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["ml_assessment"]["status"] == "unavailable"
        assert data["ml_assessment"]["prediction"] is None
        assert "IP_HOSTNAME" in {f["rule_id"] for f in data["findings"]}
        get_default_classifier.cache_clear()

    def test_missing_sha256_in_metadata_rejected_before_deserialization(self, tmp_path):
        src_dir = Path("backend/ml/model")
        shutil.copy(src_dir / "model_metadata.json", tmp_path / "model_metadata.json")
        shutil.copy(src_dir / "phishing_classifier.joblib", tmp_path / "phishing_classifier.joblib")
        meta = json.loads((tmp_path / "model_metadata.json").read_text(encoding="utf-8"))
        del meta["artifact_sha256"]
        (tmp_path / "model_metadata.json").write_text(json.dumps(meta), encoding="utf-8")
        with pytest.raises(MLArtifactError, match="artifact_sha256"):
            OfflinePhishingClassifier.from_directory(model_dir=tmp_path)

    def test_non_finite_ml_probability_degrades_gracefully(self):
        import numpy as np

        class _NanEstimator:
            def predict_proba(self, X):
                return np.asarray([[np.nan, np.nan]], dtype=float)

        meta = {
            "selected_model": "bad_nan",
            "model_version": "0.0.1",
            "recommended_threshold": 0.56,
            "feature_schema_version": FEATURE_SCHEMA_VERSION,
        }
        clf = OfflinePhishingClassifier(model=_NanEstimator(), metadata=meta)
        ctx = parse_and_validate_url("https://example.com")
        with pytest.raises(MLArtifactError, match="non-finite"):
            clf.predict(ctx)

    def test_ml_features_isolate_fragment_from_hostname_metrics(self):
        from backend.ml.feature_extractor import extract_feature_dict

        case_a = parse_and_validate_url("https://hello.secure.login.xyz")
        case_b = parse_and_validate_url("https://hello.secure.#login.xyz")

        feats_a = extract_feature_dict(case_a)
        feats_b = extract_feature_dict(case_b)

        assert feats_a["hostname_length"] == 22.0
        assert feats_a["subdomain_count"] == 2.0
        assert feats_a["lure_token_count_host"] == 2.0

        # Fragment must not leak into hostname, subdomain, or path/query features.
        assert feats_b["hostname_length"] == 12.0
        assert feats_b["subdomain_count"] == 0.0
        assert feats_b["lure_token_count_host"] == 0.0
        assert feats_b["effective_url_char_len"] == 13.0
