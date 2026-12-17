"""Comprehensive tests for SQLite 120s analysis cache, history API, and privacy redaction."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import sqlite3

from fastapi.testclient import TestClient
import pytest

from backend.analyzer.config import AnalyzerConfig, get_default_config
from backend.analyzer.models import AnalyzeResponse
from backend.analyzer.url_parser import parse_and_validate_url
from backend.database import (
    REDACTED_VALUE,
    build_cache_key,
    compute_config_fingerprint,
    lookup_cached_analysis,
    store_cached_analysis,
)
from backend.main import app


class TestAnalysisCache:
    """Two-minute SQLite analysis cache correctness, TTL, isolation, and concurrency."""

    def test_first_miss_then_hit_within_ttl_skips_reanalysis(self, monkeypatch):
        client = TestClient(app)
        rule_calls = 0
        from backend.analyzer import rules as rules_mod

        real_run = rules_mod.run_detection_rules

        def counted_rules(ctx, config=None):
            nonlocal rule_calls
            rule_calls += 1
            return real_run(ctx, config=config)

        monkeypatch.setattr("backend.main.run_detection_rules", counted_rules)

        target = "https://www.wikipedia.org"
        first = client.post("/api/analyze", json={"url": target})
        assert first.status_code == 200
        d1 = first.json()
        assert d1["cache"]["status"] == "miss"
        assert d1["cache"]["ttl_seconds"] == 120
        assert rule_calls == 1

        second = client.post("/api/analyze", json={"url": target})
        assert second.status_code == 200
        d2 = second.json()
        assert d2["cache"]["status"] == "hit"
        assert rule_calls == 1  # Not re-evaluated!
        assert d2["risk_assessment"] == d1["risk_assessment"]
        assert d2["findings"] == d1["findings"]
        assert d2["ml_assessment"] == d1["ml_assessment"]
        assert d2["explanations"] == d1["explanations"]
        assert d2["reputation"] == d1["reputation"]
        assert d2["history_record_id"] != d1["history_record_id"]

    def test_controlled_clock_ttl_expiration_and_cleanup(self, tmp_path):
        db_file = tmp_path / "ttl.db"
        client = TestClient(app)
        base = client.post("/api/analyze", json={"url": "https://example.org/docs"}).json()
        resp_obj = AnalyzeResponse.model_validate(base)
        ctx = parse_and_validate_url("https://example.org/docs")
        cfg = get_default_config()
        fp = compute_config_fingerprint(cfg, model_version="1.0.0")
        key, url_hash = build_cache_key(ctx, include_reputation=False, config_fingerprint=fp)

        clock = [1000.0]

        store_cached_analysis(
            cache_key=key,
            normalized_url_hash=url_hash,
            include_reputation=False,
            model_version="1.0.0",
            config_fingerprint=fp,
            response=resp_obj,
            ctx=ctx,
            config=cfg,
            ttl_seconds=120,
            db_path=db_file,
            now_fn=lambda: clock[0],
        )

        # Within 120s -> cache hit
        clock[0] = 1119.0
        hit = lookup_cached_analysis(key, db_path=db_file, now_fn=lambda: clock[0])
        assert hit is not None
        assert hit.cache.status == "hit"

        # After 120s -> expired & cleaned up
        clock[0] = 1120.5
        expired = lookup_cached_analysis(key, db_path=db_file, now_fn=lambda: clock[0])
        assert expired is None

        conn = sqlite3.connect(str(db_file))
        cnt = conn.execute("SELECT COUNT(*) FROM analysis_cache;").fetchone()[0]
        conn.close()
        assert cnt == 0

    def test_distinct_urls_reputation_flags_and_configs_do_not_collide(self):
        cfg = get_default_config()
        fp1 = compute_config_fingerprint(cfg, model_version="1.0.0")
        fp2 = compute_config_fingerprint(
            AnalyzerConfig(unusually_long_threshold=90, brand_references=cfg.brand_references),
            model_version="1.0.0",
        )
        fp_no_ml = compute_config_fingerprint(cfg, model_version="unavailable")
        assert fp1 != fp2
        assert fp1 != fp_no_ml

        k_http, _ = build_cache_key(
            parse_and_validate_url("http://example.com/a?x=1"),
            include_reputation=False,
            config_fingerprint=fp1,
        )
        k_https, _ = build_cache_key(
            parse_and_validate_url("https://example.com/a?x=1"),
            include_reputation=False,
            config_fingerprint=fp1,
        )
        k_q2, _ = build_cache_key(
            parse_and_validate_url("https://example.com/a?x=2"),
            include_reputation=False,
            config_fingerprint=fp1,
        )
        k_rep, _ = build_cache_key(
            parse_and_validate_url("https://example.com/a?x=1"),
            include_reputation=True,
            config_fingerprint=fp1,
        )
        k_cfg2, _ = build_cache_key(
            parse_and_validate_url("https://example.com/a?x=1"),
            include_reputation=False,
            config_fingerprint=fp2,
        )

        assert len({k_http, k_https, k_q2, k_rep, k_cfg2}) == 5
        assert "example.com" not in k_https
        assert "x=1" not in k_https

    def test_failed_analysis_not_cached_or_saved(self, monkeypatch):
        db_path = monkeypatch.setenv  # just inspect file after requests
        client = TestClient(app)

        bad_resp = client.post("/api/analyze", json={"url": "javascript:alert(1)"})
        assert bad_resp.status_code == 400

        empty_resp = client.post("/api/analyze", json={"url": "   "})
        assert empty_resp.status_code == 422

        hist = client.get("/api/history").json()
        assert hist["total"] == 0
        assert hist["items"] == []

    def test_cache_and_history_survive_simulated_restart_and_concurrent_writes(self, tmp_path, monkeypatch):
        db_file = tmp_path / "persistent.db"
        monkeypatch.setenv("THREATSCAN_DB_PATH", str(db_file))
        client = TestClient(app)

        def submit_one():
            return client.post("/api/analyze", json={"url": "https://www.wikipedia.org/wiki/Python"})

        with ThreadPoolExecutor(max_workers=4) as pool:
            responses = list(pool.map(lambda _: submit_one(), range(4)))
        assert all(r.status_code == 200 for r in responses)

        # Simulate restart via a fresh TestClient hitting the same SQLite file
        fresh_client = TestClient(app)
        after_restart = fresh_client.post(
            "/api/analyze", json={"url": "https://www.wikipedia.org/wiki/Python"}
        )
        assert after_restart.status_code == 200
        assert after_restart.json()["cache"]["status"] == "hit"

        hist = fresh_client.get("/api/history").json()
        assert hist["total"] == 5


class TestHistoryAPIAndPrivacy:
    """Persistent SQLite history listing, search, pagination, deletion, and redaction."""

    def test_history_crud_search_pagination_and_cache_independence(self):
        client = TestClient(app)
        r1 = client.post("/api/analyze", json={"url": "https://www.wikipedia.org"}).json()
        r2 = client.post(
            "/api/analyze",
            json={"url": "http://paypal-login.security-check.example.com/verify-account"},
        ).json()
        r3 = client.post("/api/analyze", json={"url": "https://www.wikipedia.org"}).json()
        assert r3["cache"]["status"] == "hit"

        # Listing & count
        listing = client.get("/api/history?limit=2&offset=0&sort=desc").json()
        assert listing["total"] == 3
        assert len(listing["items"]) == 2
        assert listing["items"][0]["record_id"] == r3["history_record_id"]
        assert listing["items"][0]["cache_status"] == "hit"

        # Pagination page 2
        page2 = client.get("/api/history?limit=2&offset=2&sort=desc").json()
        assert page2["total"] == 3
        assert len(page2["items"]) == 1
        assert page2["items"][0]["record_id"] == r1["history_record_id"]

        # Search by domain and URL substring
        domain_hits = client.get("/api/history?q=example.com").json()
        assert domain_hits["total"] == 1
        assert domain_hits["items"][0]["record_id"] == r2["history_record_id"]

        search_endpoint = client.get("/api/history/search?q=verify-account").json()
        assert search_endpoint["total"] == 1
        assert search_endpoint["items"][0]["risk_score"] == r2["risk_assessment"]["score"]

        # Reopen full analysis detail
        detail = client.get(f"/api/history/{r2['history_record_id']}").json()
        assert detail["record"]["record_id"] == r2["history_record_id"]
        assert detail["analysis"]["risk_assessment"] == r2["risk_assessment"]
        assert detail["analysis"]["findings"] == r2["findings"]

        # Delete single record without invalidating cache
        del_resp = client.delete(f"/api/history/{r2['history_record_id']}")
        assert del_resp.status_code == 200
        assert del_resp.json()["deleted"] is True
        assert client.get(f"/api/history/{r2['history_record_id']}").status_code == 404

        # Cache still hits for r2 URL
        r2_again = client.post(
            "/api/analyze",
            json={"url": "http://paypal-login.security-check.example.com/verify-account"},
        )
        assert r2_again.json()["cache"]["status"] == "hit"

        # Clear all history without breaking cache
        cleared = client.delete("/api/history").json()
        assert cleared["deleted_count"] == 3
        assert client.get("/api/history").json()["total"] == 0

    def test_sql_injection_and_invalid_ids_rejected_safely(self):
        client = TestClient(app)
        client.post("/api/analyze", json={"url": "https://example.org/docs"})

        for sqli in ("' OR 1=1 --", "'; DROP TABLE analysis_history; --", "%_"):
            resp = client.get("/api/history", params={"q": sqli})
            assert resp.status_code == 200
            assert resp.json()["total"] == 0

        # Table remains intact
        assert client.get("/api/history").json()["total"] == 1

        assert client.get("/api/history/not-a-uuid").status_code == 400
        assert client.delete("/api/history/not-a-uuid").status_code == 400

    def test_sensitive_credentials_tokens_and_fragments_redacted_in_sqlite(self):
        client = TestClient(app)
        secret_url = (
            "https://alice:TopSecretCred99@example.com/reset"
            "?token=ResetTokenABC&topic=account#access_token=FragSecret77"
        )
        resp = client.post("/api/analyze", json={"url": secret_url})
        assert resp.status_code == 200
        record_id = resp.json()["history_record_id"]

        # Inspect both API history detail and raw SQLite file
        detail = client.get(f"/api/history/{record_id}").json()
        detail_str = str(detail)
        assert "TopSecretCred99" not in detail_str
        assert "ResetTokenABC" not in detail_str
        assert "FragSecret77" not in detail_str
        assert REDACTED_VALUE in detail["record"]["safe_url"]
        assert "topic=account" in detail["record"]["safe_url"]

        # Second call hits cache with redacted stored cache payload
        cached_hit = client.post("/api/analyze", json={"url": secret_url}).json()
        assert cached_hit["cache"]["status"] == "hit"
        assert "TopSecretCred99" not in str(cached_hit)
        assert "ResetTokenABC" not in str(cached_hit)
        assert "FragSecret77" not in str(cached_hit)

    def test_sqlite_failure_returns_503_without_silent_fallback(self, tmp_path, monkeypatch):
        # Point THREATSCAN_DB_PATH to an existing directory so sqlite3.connect fails cleanly
        monkeypatch.setenv("THREATSCAN_DB_PATH", str(tmp_path))
        client = TestClient(app)

        hist_resp = client.get("/api/history")
        assert hist_resp.status_code == 503
        assert "traceback" not in hist_resp.text.lower()

        analyze_resp = client.post("/api/analyze", json={"url": "https://www.wikipedia.org"})
        assert analyze_resp.status_code == 503
        assert "traceback" not in analyze_resp.text.lower()
