"""Comprehensive tests for Phase 2 risk scoring, explanations, recommendations, and API integration."""

from fastapi.testclient import TestClient
import pytest

from backend.analyzer import (
    EXPLANATION_BUILDERS,
    Finding,
    MLAssessment,
    build_explanations,
    build_recommendations,
    classify_risk_score,
    compute_risk_assessment,
    explain_ml_assessment,
    parse_and_validate_url,
    run_detection_rules,
)
from backend.main import app
from backend.ml import MLArtifactError, get_default_classifier


def _make_finding(
    rule_id: str,
    severity: str = "medium",
    category: str = "domain_structure",
    evidence: dict | None = None,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=f"Finding for {rule_id}",
        category=category,
        severity=severity,
        description=f"Detected {rule_id}.",
        recommendation=f"Verify {rule_id}.",
        evidence=evidence,
    )


def _make_ml(
    prediction: str = "benign_like",
    prob: float = 0.05,
    threshold: float = 0.56,
    status: str = "available",
) -> MLAssessment:
    if status != "available":
        return MLAssessment(status="unavailable", message="Model unavailable.")
    return MLAssessment(
        status="available",
        prediction=prediction,
        phishing_likelihood=prob,
        threshold=threshold,
        model_name="hist_gradient_boosting",
        model_version="1.0.0",
        calibration_method="sigmoid_validation_fit",
        feature_schema_version="1.1.0",
        message="Advisory signal.",
    )


class TestDeterministicRiskScoring:
    """Correlation grouping, group caps, and threshold classification."""

    def test_no_findings_and_clear_ml_is_low_apparent_risk(self):
        assessment, per_rule = compute_risk_assessment([], _make_ml("benign_like", 0.03))
        assert assessment.score == 0
        assert assessment.deterministic_score == 0
        assert assessment.ml_score_contribution == 0
        assert assessment.risk_level == "Low"
        assert assessment.category_label == "Low apparent risk"
        assert per_rule == {}

    def test_single_low_finding_scores_low(self):
        f = _make_finding("INSECURE_HTTP_SCHEME", severity="low")
        assessment, per_rule = compute_risk_assessment([f], _make_ml("benign_like", 0.10))
        assert assessment.score == 5
        assert assessment.risk_level == "Low"
        assert per_rule == {"INSECURE_HTTP_SCHEME": 5}

    def test_multiple_related_hostname_findings_are_group_capped(self):
        # Raw sum = 25 + 25 + 10 + 5 = 65, but hostname_deception group cap is 30.
        findings = [
            _make_finding("POTENTIAL_BRAND_IMPERSONATION", severity="high"),
            _make_finding("PUNYCODE_HOMOGRAPH_RISK", severity="high"),
            _make_finding("EXCESSIVE_SUBDOMAINS", severity="medium"),
            _make_finding("UNUSUAL_TLD", severity="low"),
        ]
        assessment, per_rule = compute_risk_assessment(findings, None)
        assert assessment.deterministic_score == 30
        assert assessment.score == 30
        assert sum(per_rule.values()) == assessment.deterministic_score
        assert assessment.scoring_basis.groups[0].raw_points == 65
        assert assessment.scoring_basis.groups[0].applied_points == 30

    def test_multiple_independent_groups_accumulate_up_to_cap(self):
        findings = [
            _make_finding("POTENTIAL_BRAND_IMPERSONATION", severity="high"),  # group A -> 25
            _make_finding("IP_HOSTNAME", severity="high"),  # group B -> 25
            _make_finding("AUTHORITY_USERINFO", severity="high"),  # group B -> +20, capped at 35
            _make_finding("SUSPICIOUS_PATH_OR_QUERY", severity="medium"),  # group C -> 12
            _make_finding("INSECURE_HTTP_SCHEME", severity="low"),  # group D -> 5
        ]
        assessment, per_rule = compute_risk_assessment(findings, _make_ml("phishing_like", 0.95))
        # Deterministic: 25 + 35 + 12 + 5 = 77; ML strong = 15 -> 92 (Very High)
        assert assessment.deterministic_score == 77
        assert assessment.ml_score_contribution == 15
        assert assessment.score == 92
        assert assessment.risk_level == "Very High"
        assert sum(per_rule.values()) == 77

    def test_all_five_groups_maxed_plus_ml_maintains_score_consistency(self):
        # Phase 2 preflight invariant: maxing all 5 groups + strong ML stays <= 100
        # and deterministic_score + ml_score_contribution == score == sum(per_rule).
        findings = [
            _make_finding("POTENTIAL_BRAND_IMPERSONATION", severity="high"),
            _make_finding("PUNYCODE_HOMOGRAPH_RISK", severity="high"),
            _make_finding("IP_HOSTNAME", severity="high"),
            _make_finding("AUTHORITY_USERINFO", severity="high"),
            _make_finding("SUSPICIOUS_PATH_OR_QUERY", severity="medium"),
            _make_finding("EXTREMELY_LONG_URL", severity="medium"),
            _make_finding("INSECURE_HTTP_SCHEME", severity="low"),
            _make_finding("FUTURE_EXPERIMENTAL_RULE", severity="high"),
        ]
        assessment, per_rule = compute_risk_assessment(findings, _make_ml("phishing_like", 0.95))
        assert assessment.deterministic_score == 100
        assert assessment.score == 100
        assert assessment.ml_score_contribution == 0
        assert assessment.deterministic_score + assessment.ml_score_contribution == assessment.score
        assert sum(per_rule.values()) == assessment.deterministic_score
        assert assessment.risk_level == "Very High"

    @pytest.mark.parametrize(
        "score, expected_level, expected_label",
        [
            (0, "Low", "Low apparent risk"),
            (24, "Low", "Low apparent risk"),
            (25, "Moderate", "Moderate risk"),
            (49, "Moderate", "Moderate risk"),
            (50, "High", "High risk"),
            (74, "High", "High risk"),
            (75, "Very High", "Very high risk"),
            (100, "Very High", "Very high risk"),
        ],
    )
    def test_risk_category_boundaries(self, score, expected_level, expected_label):
        level, label = classify_risk_score(score)
        assert level == expected_level
        assert label == expected_label


class TestMLAndCombinedScoringScenarios:
    """ML bands, disagreement handling, and unavailable/missing ML behavior."""

    def test_no_deterministic_findings_plus_strong_phishing_ml(self):
        ml = _make_ml("phishing_like", prob=0.93)
        assessment, _ = compute_risk_assessment([], ml)
        assert assessment.deterministic_score == 0
        assert assessment.ml_score_contribution == 15
        assert assessment.score == 15
        assert assessment.risk_level == "Low"
        assert "advisory lexical ML" in assessment.summary

    def test_high_deterministic_findings_not_erased_by_benign_ml(self):
        findings = [
            _make_finding("IP_HOSTNAME", severity="high"),
            _make_finding("AUTHORITY_USERINFO", severity="high"),
            _make_finding("SUSPICIOUS_PATH_OR_QUERY", severity="medium"),
            _make_finding("INSECURE_HTTP_SCHEME", severity="low"),
        ]
        # Deterministic = 35 + 12 + 5 = 52 (High); benign ML contributes 0, never negative.
        assessment, _ = compute_risk_assessment(findings, _make_ml("benign_like", prob=0.05))
        assert assessment.deterministic_score == 52
        assert assessment.ml_score_contribution == 0
        assert assessment.score == 52
        assert assessment.risk_level == "High"

    def test_low_finding_plus_borderline_ml(self):
        findings = [_make_finding("SUSPICIOUS_PATH_OR_QUERY", severity="low")]
        assessment, _ = compute_risk_assessment(findings, _make_ml("phishing_like", prob=0.61))
        assert assessment.deterministic_score == 5
        assert assessment.ml_score_contribution == 6
        assert assessment.score == 11
        assert assessment.risk_level == "Low"
        assert assessment.scoring_basis.ml_band == "phishing_like_borderline"

    def test_unavailable_and_missing_ml_handled_cleanly(self):
        findings = [_make_finding("INSECURE_HTTP_SCHEME", severity="low")]

        unavail_assessment, _ = compute_risk_assessment(findings, _make_ml(status="unavailable"))
        assert unavail_assessment.ml_signal_status == "unavailable"
        assert unavail_assessment.ml_score_contribution == 0
        assert unavail_assessment.score == 5

        missing_assessment, _ = compute_risk_assessment(findings, None)
        assert missing_assessment.ml_signal_status == "not_provided"
        assert missing_assessment.ml_score_contribution == 0
        assert missing_assessment.score == 5


class TestExplanationEngineAndRecommendations:
    """Every supported rule, unknown rules, ML states, and recommendations."""

    @pytest.mark.parametrize("rule_id", sorted(EXPLANATION_BUILDERS.keys()))
    def test_every_supported_rule_has_plain_language_explanation(self, rule_id):
        evidence = {
            "ip_version": 4,
            "is_private": False,
            "destination_hostname": "other.example",
            "registered_domain": "example.com",
            "subdomain_count": 3,
            "matched_brand": "paypal",
            "location": "subdomain",
            "match_type": "exact",
            "matched_lure_tokens": ["login", "security"],
            "ascii_hostname": "xn--mnchen-3ya.de",
            "unicode_hostname": "münchen.de",
            "url_length": 180,
            "shortener_domain": "bit.ly",
            "public_suffix": "xyz",
            "path_keywords": ["login"],
            "external_redirect_params": ["forward"],
        }
        finding = _make_finding(rule_id, severity="medium", evidence=evidence)
        explanations = build_explanations([finding], {rule_id: 10})
        assert len(explanations) == 1
        item = explanations[0]
        assert item.rule_id == rule_id
        assert item.score_contribution == 10
        assert item.what_was_detected
        assert item.why_suspicious
        assert item.what_to_be_careful_about
        assert "100% safe" not in item.why_suspicious.lower()

    def test_unknown_finding_type_falls_back_safely(self):
        unknown = _make_finding("FUTURE_EXPERIMENTAL_RULE", severity="low")
        explanations = build_explanations([unknown], {"FUTURE_EXPERIMENTAL_RULE": 5})
        assert len(explanations) == 1
        assert explanations[0].rule_id == "FUTURE_EXPERIMENTAL_RULE"
        assert explanations[0].score_contribution == 5

    def test_ml_explanations_for_all_states(self):
        strong = explain_ml_assessment(_make_ml("phishing_like", 0.94), 15)
        assert strong.signal_band == "phishing_like_strong"
        assert "not confirmation" in strong.interpretation.lower()

        borderline_p = explain_ml_assessment(_make_ml("phishing_like", 0.61), 6)
        assert borderline_p.signal_band == "phishing_like_borderline"
        assert "borderline" in borderline_p.summary.lower()

        borderline_b = explain_ml_assessment(_make_ml("benign_like", 0.50), 0)
        assert borderline_b.signal_band == "benign_like_borderline"

        clear_b = explain_ml_assessment(_make_ml("benign_like", 0.03), 0)
        assert clear_b.signal_band == "benign_like_clear"
        assert "does not prove" in clear_b.interpretation.lower()

        unavail = explain_ml_assessment(_make_ml(status="unavailable"), 0)
        assert unavail.status == "unavailable"

        missing = explain_ml_assessment(None, 0)
        assert missing.status == "not_provided"

    def test_recommendations_are_relevant_and_never_advise_opening_suspicious_urls(self):
        ctx = parse_and_validate_url(
            "http://paypal-login.security-check.example.com/verify-account"
        )
        findings = run_detection_rules(ctx)
        ml = _make_ml("phishing_like", 0.93)
        assessment, _ = compute_risk_assessment(findings, ml)
        recs = build_recommendations(findings, assessment, ml)
        assert len(recs) >= 3
        combined_text = " ".join(recs).lower()
        assert "official website" in combined_text
        assert "http" in combined_text
        assert "open the suspicious link" not in combined_text


class TestPhase2APIIntegration:
    """API contract, risk assessment consistency, and ML-unavailable fallback."""

    def test_api_ordinary_and_suspicious_demonstration_responses(self):
        client = TestClient(app)

        clean_resp = client.post("/api/analyze", json={"url": "https://www.wikipedia.org"})
        assert clean_resp.status_code == 200
        clean = clean_resp.json()
        assert clean["risk_assessment"]["score"] == 0
        assert clean["risk_assessment"]["risk_level"] == "Low"
        assert clean["risk_assessment"]["category_label"] == "Low apparent risk"
        assert clean["explanations"] == []
        assert clean["ml_explanation"]["status"] == "available"
        assert len(clean["recommendations"]) >= 1
        assert clean["reputation"]["status"] == "not_requested"

        susp_resp = client.post(
            "/api/analyze",
            json={"url": "http://paypal-login.security-check.example.com/verify-account"},
        )
        assert susp_resp.status_code == 200
        susp = susp_resp.json()
        assert susp["risk_assessment"]["risk_level"] == "High"
        assert susp["risk_assessment"]["score"] == 55
        assert susp["risk_assessment"]["deterministic_score"] == 40
        assert susp["risk_assessment"]["ml_score_contribution"] == 15
        assert len(susp["explanations"]) == len(susp["findings"])
        assert (
            sum(item["score_contribution"] for item in susp["explanations"])
            == susp["risk_assessment"]["deterministic_score"]
        )

    def test_api_handles_unavailable_ml_without_breaking_risk_or_explanations(self, monkeypatch):
        def _broken_classifier():
            raise MLArtifactError("Simulated missing artifact")

        monkeypatch.setattr("backend.main.get_default_classifier", _broken_classifier)
        client = TestClient(app)
        resp = client.post("/api/analyze", json={"url": "http://192.168.1.1/login"})
        assert resp.status_code == 200
        data = resp.json()
        assert data["ml_assessment"]["status"] == "unavailable"
        assert data["ml_explanation"]["status"] == "unavailable"
        assert data["risk_assessment"]["ml_signal_status"] == "unavailable"
        assert data["risk_assessment"]["deterministic_score"] == 25
        assert data["risk_assessment"]["score"] == 25
        assert data["risk_assessment"]["risk_level"] == "Moderate"
        assert len(data["explanations"]) == len(data["findings"])
        get_default_classifier.cache_clear()

    def test_non_finite_ml_assessment_treated_as_unavailable(self):
        from backend.analyzer.models import MLAssessment

        nan_ml = MLAssessment.model_construct(
            status="available",
            prediction="benign_like",
            phishing_likelihood=float("nan"),
            threshold=0.56,
            message="corrupt float",
        )
        assessment, _ = compute_risk_assessment([], nan_ml)
        assert assessment.ml_signal_status == "unavailable"
        assert assessment.ml_score_contribution == 0
        assert assessment.score == 0

        explained = explain_ml_assessment(nan_ml, assessment.ml_score_contribution)
        assert explained.status == "unavailable"
        assert explained.score_contribution == 0

    def test_zero_finding_unverified_and_high_risk_consistency_via_api(self):
        client = TestClient(app)

        # Unverified zero-finding URL must NEVER claim "Safe" or verified legitimacy.
        unverified_resp = client.post("/api/analyze", json={"url": "https://bad-c2.com"})
        assert unverified_resp.status_code == 200
        unverified = unverified_resp.json()["risk_assessment"]
        assert unverified["score"] == 0
        assert unverified["risk_level"] == "Low"
        assert unverified["verdict_label"] == "Low Risk Signals — Unverified"
        assert "unverified" in unverified["headline"].lower()
        assert "safe" not in unverified["verdict_label"].lower()
        assert "legitimacy is not verified" in unverified["summary"].lower()

        # High-risk URL must communicate High Risk consistently across category, verdict, headline, summary.
        high_resp = client.post(
            "/api/analyze",
            json={"url": "http://paypal-secure-login-verify.xyz/account"},
        )
        assert high_resp.status_code == 200
        high_data = high_resp.json()
        high_ra = high_data["risk_assessment"]
        assert high_ra["score"] == 55
        assert high_ra["risk_level"] == "High"
        assert high_ra["category_label"] == "High risk"
        assert high_ra["verdict_label"] == "High Risk"
        assert "high-risk" in high_ra["headline"].lower()
        assert "high-risk" in high_ra["summary"].lower()
        assert any(
            "login, secure, verify" in exp["what_was_detected"]
            for exp in high_data["explanations"]
            if exp["rule_id"] == "POTENTIAL_BRAND_IMPERSONATION"
        )
