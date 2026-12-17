"""Comprehensive mocked unit and integration tests for Phase 3 VirusTotal reputation."""

import base64
from fastapi.testclient import TestClient
import httpx
import pytest

from backend.analyzer import explain_reputation, parse_and_validate_url
from backend.intelligence import (
    ReputationCache,
    clear_reputation_cache,
    generate_virustotal_url_id,
    get_virustotal_api_key,
    lookup_url_reputation,
)
from backend.main import app


@pytest.fixture(autouse=True)
def _reset_vt_cache():
    clear_reputation_cache()
    yield
    clear_reputation_cache()


def _mock_client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


class TestConfigurationAndPrivacy:
    """API key env handling, opt-in default, and zero credential/URL leakage."""

    def test_missing_and_configured_api_key(self, monkeypatch):
        monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
        assert get_virustotal_api_key() is None

        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "   ")
        assert get_virustotal_api_key() is None

        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "vt-test-secret-value")
        assert get_virustotal_api_key() == "vt-test-secret-value"

    def test_opt_in_disabled_by_default_makes_zero_requests(self, monkeypatch):
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "vt-test-secret-value")
        called = False

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal called
            called = True
            return httpx.Response(200, json={})

        ctx = parse_and_validate_url("https://example.com/private?token=abc")
        with _mock_client(handler) as client:
            res = lookup_url_reputation(ctx, include_reputation=False, http_client=client)

        assert called is False
        assert res.status == "not_requested"
        assert res.checked is False

    def test_missing_key_when_opt_in_enabled_returns_not_configured(self, monkeypatch):
        monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
        ctx = parse_and_validate_url("https://example.com")
        res = lookup_url_reputation(ctx, include_reputation=True)
        assert res.status == "not_configured"
        assert res.checked is False

    def test_secret_key_never_exposed_in_errors_or_responses(self, monkeypatch):
        secret = "SUPER-SECRET-VT-KEY-999"
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", secret)

        def handler(request: httpx.Request) -> httpx.Response:
            assert request.headers.get("x-apikey") == secret
            assert request.method == "GET"
            assert "/api/v3/urls/" in request.url.path
            return httpx.Response(401, json={"error": {"message": "bad key"}})

        ctx = parse_and_validate_url("https://example.com")
        with _mock_client(handler) as client:
            res = lookup_url_reputation(ctx, include_reputation=True, http_client=client, cache=None)
        status = explain_reputation(res)
        assert res.status == "unavailable"
        assert secret not in res.detail
        assert secret not in status.summary
        assert secret not in status.interpretation


class TestVirusTotalURLIdentifier:
    """URL ID encoding per VirusTotal API v3 RFC 4648 base64url without padding."""

    def test_url_id_matches_unpadded_urlsafe_base64(self):
        url = "https://www.wikipedia.org/"
        expected = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
        actual = generate_virustotal_url_id(url)
        assert actual == expected
        assert "=" not in actual

    def test_unicode_punycode_query_and_credentials_refused(self):
        ctx_uni = parse_and_validate_url("https://münchen.de/info?a=1%202")
        ctx_puny = parse_and_validate_url("https://xn--mnchen-3ya.de/info?a=1%202")
        assert generate_virustotal_url_id(ctx_uni.parsed.normalized_url) == generate_virustotal_url_id(
            ctx_puny.parsed.normalized_url
        )

        # Distinct queries produce distinct identifiers
        ctx_other = parse_and_validate_url("https://münchen.de/info?a=9")
        assert generate_virustotal_url_id(ctx_uni.parsed.normalized_url) != generate_virustotal_url_id(
            ctx_other.parsed.normalized_url
        )

        # Embedded credentials must NEVER be silently stripped into a modified URL ID
        ctx_creds = parse_and_validate_url("https://alice:SecretPass@example.com/login")
        with pytest.raises(ValueError, match="embedded credentials"):
            generate_virustotal_url_id(ctx_creds.parsed.normalized_url)

    @pytest.mark.parametrize(
        "cred_url",
        [
            "https://alice:SecretPass123@example.com/login",
            "https://trusted.example.com@other-host.test/verify",
            "http://bob:Pass!@192.168.1.1/admin",
        ],
    )
    def test_embedded_credentials_skip_external_lookup_completely(self, monkeypatch, cred_url):
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "vt-test-secret-value")
        request_count = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal request_count
            request_count += 1
            return httpx.Response(200, json={})

        cache = ReputationCache(max_entries=16, ttl_seconds=60)
        ctx = parse_and_validate_url(cred_url)
        with _mock_client(handler) as client:
            res = lookup_url_reputation(
                ctx,
                include_reputation=True,
                api_key="vt-test-secret-value",
                http_client=client,
                cache=cache,
            )

        assert request_count == 0
        assert res.status == "skipped_sensitive_url"
        assert res.checked is False
        assert res.cached is False
        assert len(cache._store) == 0

        explained = explain_reputation(res)
        assert explained.status == "skipped_sensitive_url"
        assert explained.checked is False
        assert "skipped" in explained.summary.lower()
        assert "embedded credentials" in explained.summary.lower()
        assert "alice" not in str(explained.model_dump())
        assert "SecretPass123" not in str(explained.model_dump())
        assert "bob" not in str(explained.model_dump())
        assert "Pass!" not in str(explained.model_dump())

        # Opt-in disabled still returns not_requested and makes 0 requests
        with _mock_client(handler) as client:
            res_disabled = lookup_url_reputation(
                ctx, include_reputation=False, http_client=client, cache=cache
            )
        assert request_count == 0
        assert res_disabled.status == "not_requested"


class TestReputationLookupStatesAndExplanations:
    """All required VT HTTP responses, network errors, malformed payloads, and wording."""

    def test_found_with_malicious_detections(self):
        def handler(request: httpx.Request) -> httpx.Response:
            assert request.method == "GET"
            assert request.url.path.startswith("/api/v3/urls/")
            return httpx.Response(
                200,
                json={
                    "data": {
                        "attributes": {
                            "last_analysis_date": 1760000000,
                            "last_analysis_stats": {
                                "malicious": 6,
                                "suspicious": 2,
                                "harmless": 60,
                                "undetected": 20,
                                "timeout": 1,
                            },
                        }
                    }
                },
            )

        ctx = parse_and_validate_url("http://paypal-login.security-check.example.com/verify-account")
        with _mock_client(handler) as client:
            res = lookup_url_reputation(
                ctx, include_reputation=True, api_key="k", http_client=client, cache=None
            )
        explained = explain_reputation(res)
        assert explained.status == "found"
        assert explained.checked is True
        assert explained.stats.malicious == 6
        assert explained.stats.suspicious == 2
        assert explained.stats.total_engines == 89
        assert explained.last_analysis_date == 1760000000
        assert explained.last_analysis_utc is not None
        assert "6 of 89" in explained.summary
        assert "third-party" in explained.interpretation.lower()

    def test_found_with_suspicious_detections_only(self):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {
                                "malicious": 0,
                                "suspicious": 3,
                                "harmless": 65,
                                "undetected": 22,
                                "timeout": 0,
                            }
                        }
                    }
                },
            )

        ctx = parse_and_validate_url("https://example.xyz/check")
        with _mock_client(handler) as client:
            res = lookup_url_reputation(
                ctx, include_reputation=True, api_key="k", http_client=client, cache=None
            )
        explained = explain_reputation(res)
        assert explained.status == "found"
        assert "3 of 90" in explained.summary
        assert "do not independently confirm" in explained.interpretation.lower()

    def test_found_with_zero_detections_never_claims_safe(self):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {
                                "malicious": 0,
                                "suspicious": 0,
                                "harmless": 70,
                                "undetected": 20,
                                "timeout": 0,
                            }
                        }
                    }
                },
            )

        ctx = parse_and_validate_url("https://www.wikipedia.org")
        with _mock_client(handler) as client:
            res = lookup_url_reputation(
                ctx, include_reputation=True, api_key="k", http_client=client, cache=None
            )
        explained = explain_reputation(res)
        assert explained.status == "found"
        assert "0 malicious and 0 suspicious" in explained.summary
        assert "does not guarantee" in explained.interpretation.lower()

    def test_not_found_404_never_claims_safe(self):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(404, json={"error": {"code": "NotFoundError"}})

        ctx = parse_and_validate_url("https://unseen-new-site.example.org")
        with _mock_client(handler) as client:
            res = lookup_url_reputation(
                ctx, include_reputation=True, api_key="k", http_client=client, cache=None
            )
        explained = explain_reputation(res)
        assert explained.status == "not_found"
        assert explained.checked is True
        assert "does not mean the url is safe" in explained.interpretation.lower()

    def test_rate_limit_429_does_not_retry_loop(self):
        attempts = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal attempts
            attempts += 1
            return httpx.Response(429, json={"error": {"code": "QuotaExceededError"}})

        ctx = parse_and_validate_url("https://example.com")
        with _mock_client(handler) as client:
            res = lookup_url_reputation(
                ctx, include_reputation=True, api_key="k", http_client=client, cache=None
            )
        explained = explain_reputation(res)
        assert attempts == 1
        assert explained.status == "rate_limited"
        assert explained.checked is False

    def test_timeout_and_connection_failures(self):
        def timeout_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("Timed out", request=request)

        def connect_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("DNS/network failed", request=request)

        ctx = parse_and_validate_url("https://example.com")
        with _mock_client(timeout_handler) as client:
            res_t = lookup_url_reputation(
                ctx, include_reputation=True, api_key="k", http_client=client, cache=None
            )
        assert explain_reputation(res_t).status == "timeout"

        with _mock_client(connect_handler) as client:
            res_c = lookup_url_reputation(
                ctx, include_reputation=True, api_key="k", http_client=client, cache=None
            )
        assert explain_reputation(res_c).status == "unavailable"

    @pytest.mark.parametrize(
        "response",
        [
            httpx.Response(200, content=b"not-json"),
            httpx.Response(200, json={"unexpected": "structure"}),
            httpx.Response(200, json={"data": {"attributes": {"last_analysis_stats": {"malicious": "bad"}}}}),
            httpx.Response(418, json={"error": "unexpected"}),
        ],
    )
    def test_malformed_and_unexpected_responses_handled_safely(self, response):
        def handler(request: httpx.Request) -> httpx.Response:
            return response

        ctx = parse_and_validate_url("https://example.com")
        with _mock_client(handler) as client:
            res = lookup_url_reputation(
                ctx, include_reputation=True, api_key="k", http_client=client, cache=None
            )
        assert res.status == "error"
        assert res.checked is False


class TestReputationCaching:
    """Bounded TTL cache, privacy-hashed keys, and no caching of errors."""

    def test_cache_hits_on_found_and_skips_errors(self):
        calls = 0
        cache = ReputationCache(max_entries=2, ttl_seconds=60)

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(
                200,
                json={
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {
                                "malicious": 0,
                                "suspicious": 0,
                                "harmless": 50,
                                "undetected": 10,
                                "timeout": 0,
                            }
                        }
                    }
                },
            )

        ctx = parse_and_validate_url("https://example.com/articles?topic=networking")
        with _mock_client(handler) as client:
            first = lookup_url_reputation(
                ctx, include_reputation=True, api_key="k", http_client=client, cache=cache
            )
            second = lookup_url_reputation(
                ctx, include_reputation=True, api_key="k", http_client=client, cache=cache
            )

        assert calls == 1
        assert first.cached is False
        assert second.cached is True
        # Raw URL / query parameters must never appear as cache keys
        assert all("topic=networking" not in k and "example.com" not in k for k in cache._store.keys())

        # Errors must not be cached
        err_calls = 0

        def err_handler(request: httpx.Request) -> httpx.Response:
            nonlocal err_calls
            err_calls += 1
            return httpx.Response(503)

        ctx2 = parse_and_validate_url("https://other.example.org")
        with _mock_client(err_handler) as client:
            lookup_url_reputation(
                ctx2, include_reputation=True, api_key="k", http_client=client, cache=cache
            )
            lookup_url_reputation(
                ctx2, include_reputation=True, api_key="k", http_client=client, cache=cache
            )
        assert err_calls == 2


class TestPhase3APIIntegration:
    """FastAPI /api/analyze opt-in behavior and isolation from local scoring."""

    def test_api_default_opt_in_false_and_missing_key_opt_in_true(self, monkeypatch):
        monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
        client = TestClient(app)

        default_resp = client.post("/api/analyze", json={"url": "https://www.wikipedia.org"})
        assert default_resp.status_code == 200
        assert default_resp.json()["reputation"]["status"] == "not_requested"

        opt_in_resp = client.post(
            "/api/analyze",
            json={"url": "https://www.wikipedia.org", "include_reputation": True},
        )
        assert opt_in_resp.status_code == 200
        data = opt_in_resp.json()
        assert data["reputation"]["status"] == "not_configured"
        assert data["risk_assessment"]["score"] == 0
        assert data["ml_assessment"]["status"] == "available"

    def test_api_reputation_failure_or_success_preserves_phase2_score_and_findings(
        self, monkeypatch, tmp_path
    ):
        client = TestClient(app)
        target = "http://paypal-login.security-check.example.com/verify-account"

        # Baseline without reputation
        baseline = client.post("/api/analyze", json={"url": target}).json()

        # Successful mocked reputation with malicious detections
        from backend.intelligence.reputation import ReputationLookupResult, ReputationStatsResult

        def fake_found(ctx, *, include_reputation=False, **kwargs):
            return ReputationLookupResult(
                status="found",
                provider="virustotal",
                checked=True,
                stats=ReputationStatsResult(
                    malicious=5, suspicious=1, harmless=60, undetected=20, timeout=0, total_engines=86
                ),
                last_analysis_date=1760000000,
                last_analysis_utc="2025-10-09T05:20:00+00:00",
                detail="ok",
            )

        monkeypatch.setattr("backend.main.lookup_url_reputation", fake_found)
        with_rep = client.post(
            "/api/analyze", json={"url": target, "include_reputation": True}
        ).json()
        assert with_rep["reputation"]["status"] == "found"
        assert with_rep["reputation"]["stats"]["malicious"] == 5
        assert with_rep["findings"] == baseline["findings"]
        assert with_rep["ml_assessment"] == baseline["ml_assessment"]
        assert with_rep["risk_assessment"]["score"] == baseline["risk_assessment"]["score"]
        assert any("virustotal" in rec.lower() for rec in with_rep["recommendations"])

        # Failed lookup preserves local analysis completely (isolate cache from found case)
        monkeypatch.setenv("THREATSCAN_DB_PATH", str(tmp_path / "timeout_case.db"))

        def fake_timeout(ctx, *, include_reputation=False, **kwargs):
            return ReputationLookupResult(
                status="timeout", provider="virustotal", checked=False, detail="timeout"
            )

        monkeypatch.setattr("backend.main.lookup_url_reputation", fake_timeout)
        failed_rep = client.post(
            "/api/analyze", json={"url": target, "include_reputation": True}
        ).json()
        assert failed_rep["reputation"]["status"] == "timeout"
        assert failed_rep["findings"] == baseline["findings"]
        assert failed_rep["ml_assessment"] == baseline["ml_assessment"]
        assert failed_rep["risk_assessment"]["score"] == baseline["risk_assessment"]["score"]

    def test_api_credential_url_returns_skipped_sensitive_url_with_zero_external_calls(
        self, monkeypatch
    ):
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "vt-test-secret-value")
        external_calls = 0

        def fail_if_called(*args, **kwargs):
            nonlocal external_calls
            external_calls += 1
            raise AssertionError("External HTTP client must not be invoked for credential URLs")

        monkeypatch.setattr("backend.intelligence.reputation.httpx.Client.get", fail_if_called)

        client = TestClient(app)
        resp = client.post(
            "/api/analyze",
            json={
                "url": "https://alice:SuperSecretPass123@example.com/login",
                "include_reputation": True,
            },
        )
        assert resp.status_code == 200
        data = resp.json()

        assert external_calls == 0
        assert data["reputation"]["status"] == "skipped_sensitive_url"
        assert data["reputation"]["checked"] is False
        assert "embedded credentials" in data["reputation"]["summary"].lower()
        assert "SuperSecretPass123" not in str(data["reputation"])
        assert "alice" not in str(data["reputation"])
        assert "AUTHORITY_USERINFO" in {f["rule_id"] for f in data["findings"]}
        assert data["ml_assessment"]["status"] == "available"
        assert data["risk_assessment"]["score"] >= 20

    @pytest.mark.parametrize(
        "sensitive_url,secret_fragment",
        [
            ("https://example.com/reset?token=ResetSecretToken999", "ResetSecretToken999"),
            ("https://example.com/callback?api_key=VtSecretKey123", "VtSecretKey123"),
            ("https://example.com/profile?email=alice@corp.example", "alice@corp.example"),
            (
                "https://example.com/oauth#access_token=FragBearerXYZ",
                "FragBearerXYZ",
            ),
        ],
    )
    def test_sensitive_query_or_fragment_skips_virustotal_lookup(
        self, monkeypatch, sensitive_url, secret_fragment
    ):
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "vt-test-secret-value")
        calls = 0

        def fail_if_called(*args, **kwargs):
            nonlocal calls
            calls += 1
            raise AssertionError("VirusTotal must not be called for sensitive query/fragment URLs")

        monkeypatch.setattr("backend.intelligence.reputation.httpx.Client.get", fail_if_called)

        ctx = parse_and_validate_url(sensitive_url)
        res = lookup_url_reputation(ctx, include_reputation=True)
        assert calls == 0
        assert res.status == "skipped_sensitive_url"
        assert res.checked is False
        assert secret_fragment not in res.detail

        explained = explain_reputation(res)
        assert explained.status == "skipped_sensitive_url"
        assert secret_fragment not in str(explained.model_dump())

    def test_env_loader_reads_key_safely_and_preserves_explicit_overrides(
        self, tmp_path, monkeypatch
    ):
        from backend.env_loader import load_env_file

        env_file = tmp_path / ".env"
        env_file.write_text(
            '# Comment line\nVIRUSTOTAL_API_KEY="placeholder-loaded-from-dotenv"\n',
            encoding="utf-8",
        )
        monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
        loaded = load_env_file(env_file)
        assert "VIRUSTOTAL_API_KEY" in loaded
        assert get_virustotal_api_key() == "placeholder-loaded-from-dotenv"

        # Explicit empty process override must NOT be overwritten by .env
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "")
        assert load_env_file(env_file) == []
        assert get_virustotal_api_key() is None
