"""API integration tests for FastAPI health and URL analysis endpoints."""

from fastapi.testclient import TestClient

from backend.analyzer.url_parser import MAX_URL_LENGTH
from backend.main import app

client = TestClient(app)


def test_health_endpoint():
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "application": "ThreatScan",
    }


def test_analyze_ordinary_demonstration_url():
    response = client.post("/api/analyze", json={"url": "https://www.wikipedia.org"})
    assert response.status_code == 200
    data = response.json()

    assert data["url"] == "https://www.wikipedia.org"
    assert data["analysis_status"] == "completed"
    assert data["parsed_url"]["scheme"] == "https"
    assert data["parsed_url"]["hostname"] == "www.wikipedia.org"
    assert data["parsed_url"]["registered_domain"] == "wikipedia.org"
    assert data["parsed_url"]["subdomain"] == "www"
    assert data["parsed_url"]["is_ip_address"] is False
    assert data["parsed_url"]["has_credentials"] is False
    assert data["findings"] == []
    assert data["total_findings"] == 0
    assert data["reputation"]["status"] == "not_requested"
    assert "does not guarantee" in data["disclaimer"].lower()


def test_analyze_suspicious_demonstration_url():
    target = "http://paypal-login.security-check.example.com/verify-account"
    response = client.post("/api/analyze", json={"url": target})
    assert response.status_code == 200
    data = response.json()

    assert data["url"] == target
    assert data["parsed_url"]["scheme"] == "http"
    assert data["parsed_url"]["registered_domain"] == "example.com"
    assert data["parsed_url"]["subdomain"] == "paypal-login.security-check"

    rule_ids = {f["rule_id"] for f in data["findings"]}
    assert "POTENTIAL_BRAND_IMPERSONATION" in rule_ids
    assert "EXCESSIVE_SUBDOMAINS" in rule_ids
    assert "INSECURE_HTTP_SCHEME" in rule_ids
    assert "SUSPICIOUS_PATH_OR_QUERY" in rule_ids
    assert data["total_findings"] == len(data["findings"])


def test_analyze_ip_multi_psl_and_port_urls():
    ip_resp = client.post("/api/analyze", json={"url": "http://192.168.1.1/login"})
    assert ip_resp.status_code == 200
    ip_data = ip_resp.json()
    assert ip_data["parsed_url"]["is_ip_address"] is True
    assert ip_data["parsed_url"]["registered_domain"] is None
    assert "IP_HOSTNAME" in {f["rule_id"] for f in ip_data["findings"]}

    psl_resp = client.post("/api/analyze", json={"url": "https://sub.service.gov.uk"})
    assert psl_resp.status_code == 200
    psl_data = psl_resp.json()
    assert psl_data["parsed_url"]["registered_domain"] == "service.gov.uk"
    assert psl_data["parsed_url"]["subdomain"] == "sub"
    assert psl_data["total_findings"] == 0

    port_resp = client.post(
        "/api/analyze", json={"url": "https://example.com:8443/login?next=dashboard"}
    )
    assert port_resp.status_code == 200
    port_data = port_resp.json()
    assert port_data["parsed_url"]["port"] == 8443
    assert port_data["parsed_url"]["query_parameter_names"] == ["next"]


def test_credentials_not_leaked_in_response():
    secret_url = "https://alice:SuperSecretPass123@example.com/login"
    response = client.post("/api/analyze", json={"url": secret_url})
    assert response.status_code == 200
    data = response.json()
    assert data["parsed_url"]["has_credentials"] is True
    assert data["parsed_url"]["normalized_url"] == "https://alice:***@example.com/login"
    assert "SuperSecretPass123" not in data["parsed_url"]["normalized_url"]
    assert "SuperSecretPass123" not in data["parsed_url"]["hostname"]
    assert "SuperSecretPass123" not in str(data["findings"])


def test_invalid_inputs_return_clean_validation_errors():
    # Empty / whitespace rejected at Pydantic layer (422)
    for empty_val in ("", "   "):
        resp = client.post("/api/analyze", json={"url": empty_val})
        assert resp.status_code == 422

    # Unsupported / malformed URLs rejected cleanly at parser layer (400)
    for bad_url in (
        "javascript:alert(1)",
        "file:///etc/passwd",
        "data:text/html,hi",
        "example.com",
        "https://example.com/%ZZ",
        "https://999.999.999.999/login",
        "https://example.com/" + ("x" * MAX_URL_LENGTH),
    ):
        resp = client.post("/api/analyze", json={"url": bad_url})
        assert resp.status_code == 400
        body = resp.json()
        assert "detail" in body
        assert "Traceback" not in body["detail"]


def test_cors_allows_configured_frontend_origin():
    response = client.options(
        "/api/analyze",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "Content-Type",
        },
    )
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == "http://localhost:5173"


def test_analyze_punycode_shortener_and_long_urls():
    puny_resp = client.post("/api/analyze", json={"url": "https://xn--80ak6aa92e.example.com"})
    assert puny_resp.status_code == 200
    puny_rules = {f["rule_id"] for f in puny_resp.json()["findings"]}
    assert "PUNYCODE_IDN" in puny_rules or "PUNYCODE_HOMOGRAPH_RISK" in puny_rules

    short_resp = client.post("/api/analyze", json={"url": "https://bit.ly/3xDemo"})
    assert short_resp.status_code == 200
    short_rules = {f["rule_id"] for f in short_resp.json()["findings"]}
    assert "URL_SHORTENER" in short_rules

    long_resp = client.post(
        "/api/analyze",
        json={"url": "https://example.com/path/" + ("a" * 160)},
    )
    assert long_resp.status_code == 200
    long_rules = {f["rule_id"] for f in long_resp.json()["findings"]}
    assert "EXTREMELY_LONG_URL" in long_rules


def test_analyze_reputation_opt_in_not_configured_without_key(monkeypatch):
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    response = client.post(
        "/api/analyze",
        json={"url": "https://www.wikipedia.org", "include_reputation": True},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["reputation"]["status"] == "not_configured"
    assert data["reputation"]["checked"] is False


def test_analyze_reputation_skips_credentials_and_hides_secrets(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "placeholder-unused-for-cred-url")
    secret_url = "http://alice:VerySecretToken99@example.com/login"
    response = client.post(
        "/api/analyze",
        json={"url": secret_url, "include_reputation": True},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["reputation"]["status"] == "skipped_sensitive_url"
    assert data["reputation"]["checked"] is False
    assert "VerySecretToken99" not in str(data["reputation"])
    assert "alice" not in str(data["reputation"])
    assert "VerySecretToken99" not in str(data["explanations"])


def test_security_headers_and_no_store_on_analyze():
    health_resp = client.get("/api/health")
    assert health_resp.headers.get("x-content-type-options") == "nosniff"
    assert health_resp.headers.get("x-frame-options") == "DENY"
    assert health_resp.headers.get("referrer-policy") == "no-referrer"

    analyze_resp = client.post("/api/analyze", json={"url": "https://www.wikipedia.org"})
    assert analyze_resp.status_code == 200
    assert analyze_resp.headers.get("cache-control") == "no-store"
    assert analyze_resp.headers.get("x-content-type-options") == "nosniff"
    assert analyze_resp.headers.get("referrer-policy") == "no-referrer"


def test_api_skips_reputation_for_sensitive_query_and_preserves_local_analysis(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "vt-secret-never-used")
    resp = client.post(
        "/api/analyze",
        json={
            "url": "https://example.com/reset?token=TopSecretReset987",
            "include_reputation": True,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["reputation"]["status"] == "skipped_sensitive_url"
    assert data["reputation"]["checked"] is False
    assert "TopSecretReset987" not in str(data["reputation"])


def test_api_fragment_and_trailing_dot_consistency_and_cache_separation():
    case_a = client.post("/api/analyze", json={"url": "https://hello.secure.login.xyz"}).json()
    assert case_a["parsed_url"]["hostname"] == "hello.secure.login.xyz"
    assert case_a["parsed_url"]["fragment"] is None
    assert case_a["risk_assessment"]["score"] == 27
    assert case_a["risk_assessment"]["risk_level"] == "Moderate"

    case_b = client.post("/api/analyze", json={"url": "https://hello.secure.#login.xyz"}).json()
    assert case_b["parsed_url"]["hostname"] == "hello.secure"
    assert case_b["parsed_url"]["fragment"] == "login.xyz"
    assert case_b["parsed_url"]["has_trailing_dot"] is True
    assert case_b["risk_assessment"]["score"] == 27
    assert case_b["risk_assessment"]["risk_level"] == "Moderate"
    assert {f["rule_id"] for f in case_b["findings"]} == {
        "TRAILING_DOT_HOSTNAME",
        "SUSPICIOUS_FRAGMENT_PATTERN",
    }

    # Cache keys must not collide between https://example.com/# and https://example.com.
    clean_hash = client.post("/api/analyze", json={"url": "https://example.com/#"}).json()
    trailing = client.post("/api/analyze", json={"url": "https://example.com."}).json()
    assert clean_hash["risk_assessment"]["score"] == 0
    assert trailing["parsed_url"]["has_trailing_dot"] is True
    assert trailing["risk_assessment"]["score"] == 5
    assert [f["rule_id"] for f in trailing["findings"]] == ["TRAILING_DOT_HOSTNAME"]

    section = client.post("/api/analyze", json={"url": "https://example.com/page#section"}).json()
    assert section["risk_assessment"]["score"] == 0
    assert section["parsed_url"]["fragment"] == "section"

    double_hash = client.post("/api/analyze", json={"url": "https://example.com/path##fragment"}).json()
    assert double_hash["risk_assessment"]["score"] == 0
    assert double_hash["parsed_url"]["fragment"] == "#fragment"

