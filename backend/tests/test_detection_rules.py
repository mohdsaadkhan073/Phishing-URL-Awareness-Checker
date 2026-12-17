"""Unit tests for generalized static detection rules and false-positive resistance."""

import pytest

from backend.analyzer.rules import AnalyzerConfig, run_detection_rules
from backend.analyzer.url_parser import parse_and_validate_url


def _rule_ids(url: str, config: AnalyzerConfig | None = None) -> list[str]:
    ctx = parse_and_validate_url(url)
    findings = run_detection_rules(ctx, config=config)
    return [f.rule_id for f in findings]


def _findings_by_id(url: str, config: AnalyzerConfig | None = None) -> dict[str, object]:
    ctx = parse_and_validate_url(url)
    findings = run_detection_rules(ctx, config=config)
    return {f.rule_id: f for f in findings}


class TestSuspiciousPatternRules:
    """8.5 Individual rule verification across diverse URL patterns."""

    def test_ip_hostname_public_and_private(self):
        pub = _findings_by_id("https://93.184.216.34/portal")
        assert "IP_HOSTNAME" in pub
        assert pub["IP_HOSTNAME"].severity == "high"

        priv = _findings_by_id("http://192.168.1.1/login")
        assert "IP_HOSTNAME" in priv
        assert priv["IP_HOSTNAME"].severity == "medium"

        v6 = _findings_by_id("http://[2001:db8::1]/login")
        assert "IP_HOSTNAME" in v6

    def test_url_length_thresholds_and_no_double_counting(self):
        normal = _rule_ids("https://example.com/about")
        assert "UNUSUALLY_LONG_URL" not in normal
        assert "EXTREMELY_LONG_URL" not in normal

        unusual_url = "https://example.com/" + ("a" * 70)
        assert len(unusual_url) > 75
        unusual = _rule_ids(unusual_url)
        assert "UNUSUALLY_LONG_URL" in unusual
        assert "EXTREMELY_LONG_URL" not in unusual

        extreme_url = "https://example.com/" + ("a" * 160)
        extreme = _rule_ids(extreme_url)
        assert "EXTREMELY_LONG_URL" in extreme
        assert "UNUSUALLY_LONG_URL" not in extreme

    def test_authority_userinfo_detected(self):
        findings = _findings_by_id("https://trusted.example.com@other-host.test/login")
        assert "AUTHORITY_USERINFO" in findings
        assert findings["AUTHORITY_USERINFO"].severity == "high"
        assert "password" not in str(findings["AUTHORITY_USERINFO"].evidence)

    def test_excessive_subdomains_from_tldextract(self):
        findings = _findings_by_id("https://a.b.c.example.com/page")
        assert "EXCESSIVE_SUBDOMAINS" in findings
        assert findings["EXCESSIVE_SUBDOMAINS"].severity == "medium"

        # Multi-level public suffix with single subdomain is NOT excessive.
        assert "EXCESSIVE_SUBDOMAINS" not in _rule_ids("https://sub.service.gov.uk")

    def test_punycode_and_homograph_detection(self):
        # Single-script legitimate IDN (German umlaut) -> low informational warning
        legit_idn = _findings_by_id("https://münchen.de")
        assert "PUNYCODE_IDN" in legit_idn
        assert legit_idn["PUNYCODE_IDN"].severity == "low"

        # Mixed-script Cyrillic 'а' + Latin 'pple' -> high homograph risk
        cyrillic_a = "\u0430"
        homograph = _findings_by_id(f"https://{cyrillic_a}pple.com")
        assert "PUNYCODE_HOMOGRAPH_RISK" in homograph
        assert homograph["PUNYCODE_HOMOGRAPH_RISK"].severity == "high"

    def test_brand_impersonation_patterns(self):
        # Brand token in subdomain of unrelated registered domain
        sub_imp = _findings_by_id(
            "http://paypal-login.security-check.example.com/verify-account"
        )
        assert "POTENTIAL_BRAND_IMPERSONATION" in sub_imp
        assert sub_imp["POTENTIAL_BRAND_IMPERSONATION"].severity == "high"

        # Homoglyph substitution in registered domain ('paypa1')
        homoglyph_brand = _findings_by_id("https://paypa1-support.net/help")
        assert "POTENTIAL_BRAND_IMPERSONATION" in homoglyph_brand

        # Typo / edit distance in registered domain ('microsft' or 'netflx')
        typo_brand = _findings_by_id("https://netflx-billing.org/update")
        assert "POTENTIAL_BRAND_IMPERSONATION" in typo_brand

        # Unhyphenated compound brand+lure SLD ('paypallogin.org')
        compound_brand = _findings_by_id("https://paypallogin.org")
        assert "POTENTIAL_BRAND_IMPERSONATION" in compound_brand

    def test_http_protocol_warning_is_low_severity(self):
        findings = _findings_by_id("http://example.org/news")
        assert "INSECURE_HTTP_SCHEME" in findings
        assert findings["INSECURE_HTTP_SCHEME"].severity == "low"

    def test_url_shorteners_checked_against_registered_domain(self):
        short = _findings_by_id("https://bit.ly/3xAbCdE")
        assert "URL_SHORTENER" in short
        assert short["URL_SHORTENER"].severity == "medium"

        # Short path on non-shortener domain must NOT trigger URL_SHORTENER.
        assert "URL_SHORTENER" not in _rule_ids("https://example.org/a")

    def test_unusual_tld_configured(self):
        findings = _findings_by_id("https://portal.example.xyz/info")
        assert "UNUSUAL_TLD" in findings
        assert findings["UNUSUAL_TLD"].severity == "low"

    def test_suspicious_path_and_external_redirect_query(self):
        redirect_findings = _findings_by_id(
            "https://example.com/path?redirect=another.com"
        )
        assert "SUSPICIOUS_PATH_OR_QUERY" in redirect_findings
        assert redirect_findings["SUSPICIOUS_PATH_OR_QUERY"].severity == "medium"

        sensitive_param = _findings_by_id(
            "https://example.com/auth?otp=123456"
        )
        assert "SUSPICIOUS_PATH_OR_QUERY" in sensitive_param
        assert sensitive_param["SUSPICIOUS_PATH_OR_QUERY"].severity == "medium"
        # Ensure secret value itself is not exposed in evidence
        assert "123456" not in str(sensitive_param["SUSPICIOUS_PATH_OR_QUERY"].evidence)


class TestFalsePositiveControls:
    """8.7 Ensure legitimate URLs are not falsely flagged or misclassified."""

    def test_official_brand_subdomains_not_flagged_for_impersonation(self):
        for official_url in (
            "https://www.paypal.com/signin",
            "https://accounts.google.com/v3/signin",
            "https://login.microsoftonline.com/common/oauth2",
            "https://docs.github.com/en/get-started",
        ):
            assert "POTENTIAL_BRAND_IMPERSONATION" not in _rule_ids(official_url)

    def test_brand_word_in_path_not_flagged_for_impersonation(self):
        url = "https://news.example.org/articles/2026/paypal-and-apple-security-update"
        assert "POTENTIAL_BRAND_IMPERSONATION" not in _rule_ids(url)

    def test_unrelated_word_containing_brand_substring_not_flagged(self):
        assert "POTENTIAL_BRAND_IMPERSONATION" not in _rule_ids(
            "https://pineapple-recipes.example.org/desserts"
        )
        assert "POTENTIAL_BRAND_IMPERSONATION" not in _rule_ids(
            "https://applebees-menu.example.org/"
        )

    def test_at_in_path_or_query_not_flagged_as_authority_userinfo(self):
        assert "AUTHORITY_USERINFO" not in _rule_ids("https://example.com/a@b")
        assert "AUTHORITY_USERINFO" not in _rule_ids("https://example.com/%40account")
        assert "AUTHORITY_USERINFO" not in _rule_ids(
            "https://example.com/contact?email=support@example.com"
        )

    def test_legitimate_login_url_only_gets_low_contextual_reminder(self):
        findings = _findings_by_id("https://example.com:8443/login?next=dashboard")
        assert list(findings.keys()) == ["SUSPICIOUS_PATH_OR_QUERY"]
        assert findings["SUSPICIOUS_PATH_OR_QUERY"].severity == "low"

    def test_legitimate_ordinary_url_produces_zero_findings(self):
        assert _rule_ids("https://www.wikipedia.org") == []
        assert _rule_ids("https://sub.service.gov.uk") == []


class TestGeneralizationAndConfigurability:
    """8.8 Generalization across unseen domains and custom AnalyzerConfig."""

    @pytest.mark.parametrize(
        "unseen_url",
        [
            "https://uniklinik-freiburg.de/patienten",
            "https://data.nsw.gov.au/search?dataset=transport",
            "https://archive.is/2026/research",
            "https://compute-1.internal-region.unseen-cloud.org/status",
            "http://dev-portal.unseen-startup.io/health",
        ],
    )
    def test_arbitrary_unseen_domains_analyze_cleanly(self, unseen_url):
        ctx = parse_and_validate_url(unseen_url)
        findings = run_detection_rules(ctx)
        assert isinstance(findings, list)
        for finding in findings:
            assert finding.rule_id
            assert finding.description
            assert finding.recommendation

    def test_custom_config_thresholds_respected(self):
        custom = AnalyzerConfig(unusually_long_threshold=20, extremely_long_threshold=40)
        assert "UNUSUALLY_LONG_URL" in _rule_ids("https://example.com/123456", config=custom)
        assert "EXTREMELY_LONG_URL" in _rule_ids(
            "https://example.com/1234567890123456789012345", config=custom
        )

    def test_unknown_brand_with_stacked_hostname_lures_detected(self):
        # 'acme' is not in brand_references.json, yet stacked lure terms are caught generically.
        findings = _findings_by_id(
            "http://acme-login.security-check.example.com/verify-account"
        )
        assert "POTENTIAL_BRAND_IMPERSONATION" not in findings
        assert "HOSTNAME_SECURITY_LURE" in findings
        assert findings["HOSTNAME_SECURITY_LURE"].severity == "medium"

    def test_single_standard_service_subdomain_does_not_trigger_lure_rule(self):
        assert "HOSTNAME_SECURITY_LURE" not in _rule_ids("https://login.example.com/auth")
        assert "HOSTNAME_SECURITY_LURE" not in _rule_ids("https://support.example.org/")

    def test_known_brand_does_not_duplicate_hostname_security_lure(self):
        findings = _findings_by_id(
            "http://paypal-login.security-check.example.com/verify-account"
        )
        assert "POTENTIAL_BRAND_IMPERSONATION" in findings
        assert "HOSTNAME_SECURITY_LURE" not in findings

    def test_unknown_url_shortener_processed_without_error(self):
        findings = _rule_ids("https://t.ly/unlisted-demo")
        assert "URL_SHORTENER" not in findings

    def test_cross_domain_redirect_in_unlisted_param_vs_same_domain_sso(self):
        cross_domain = _findings_by_id(
            "https://example.com/jump?forward=https://external-target.test/login"
        )
        assert "SUSPICIOUS_PATH_OR_QUERY" in cross_domain
        assert cross_domain["SUSPICIOUS_PATH_OR_QUERY"].severity == "medium"

        same_domain_sso = _findings_by_id(
            "https://auth.example.com/login?redirect_uri=https://app.example.com/callback"
        )
        assert "SUSPICIOUS_PATH_OR_QUERY" in same_domain_sso
        assert same_domain_sso["SUSPICIOUS_PATH_OR_QUERY"].severity == "low"

    def test_subdomain_compound_brand_lures_detected(self):
        for url, expected_token in (
            ("http://paypalaccount.example.com/login", "paypalaccount"),
            ("http://loginpaypal.example.com/verify", "loginpaypal"),
        ):
            findings = _findings_by_id(url)
            assert "POTENTIAL_BRAND_IMPERSONATION" in findings
            f = findings["POTENTIAL_BRAND_IMPERSONATION"]
            assert f.severity == "high"
            assert f.evidence["location"] == "subdomain"
            assert f.evidence["match_type"] == "compound_lure"
            assert f.evidence["matched_token"] == expected_token

    def test_concatenated_hostname_security_lure_detected(self):
        findings = _findings_by_id("https://secureverify.example.net/portal")
        assert "HOSTNAME_SECURITY_LURE" in findings
        lures = findings["HOSTNAME_SECURITY_LURE"].evidence["matched_lure_tokens"]
        assert "secure" in lures
        assert "verify" in lures

    def test_non_lure_multiword_brand_subdomain_not_escalated_to_high(self):
        findings = _findings_by_id("https://apple-picking.example.org/recipes")
        assert "POTENTIAL_BRAND_IMPERSONATION" in findings
        assert findings["POTENTIAL_BRAND_IMPERSONATION"].severity == "medium"

    def test_brand_impersonation_retains_cooccurring_lure_tokens_in_evidence(self):
        findings = _findings_by_id("http://paypal-secure-login-verify.xyz/account")
        assert "POTENTIAL_BRAND_IMPERSONATION" in findings
        assert findings["POTENTIAL_BRAND_IMPERSONATION"].evidence.get(
            "matched_lure_tokens"
        ) == ["login", "secure", "verify"]

    def test_fragment_boundary_and_trailing_dot_detection_rules(self):
        case_a = _findings_by_id("https://hello.secure.login.xyz")
        assert set(case_a.keys()) == {
            "HOSTNAME_SECURITY_LURE",
            "EXCESSIVE_SUBDOMAINS",
            "UNUSUAL_TLD",
        }

        case_b = _findings_by_id("https://hello.secure.#login.xyz")
        assert "TRAILING_DOT_HOSTNAME" in case_b
        assert case_b["TRAILING_DOT_HOSTNAME"].severity == "medium"
        assert case_b["TRAILING_DOT_HOSTNAME"].evidence["dot_before_fragment"] is True
        assert "SUSPICIOUS_FRAGMENT_PATTERN" in case_b
        assert case_b["SUSPICIOUS_FRAGMENT_PATTERN"].severity == "medium"
        # Hostname rules must never conflate fragment content with hostname.
        assert "UNUSUAL_TLD" not in case_b
        assert "EXCESSIVE_SUBDOMAINS" not in case_b

        trailing_only = _findings_by_id("https://example.com.")
        assert list(trailing_only.keys()) == ["TRAILING_DOT_HOSTNAME"]
        assert trailing_only["TRAILING_DOT_HOSTNAME"].severity == "low"

        single_label = _findings_by_id("https://example")
        assert list(single_label.keys()) == ["SINGLE_LABEL_HOSTNAME"]
        assert single_label["SINGLE_LABEL_HOSTNAME"].severity == "low"

        # Ordinary fragments must not produce warnings.
        assert _rule_ids("https://example.com/page#section") == []
        assert _rule_ids("https://example.com/#") == []
        assert _rule_ids("https://example.com/path##fragment") == []

        # Login fragment is strictly contextual low severity.
        frag_login = _findings_by_id("https://example.com/#login")
        assert list(frag_login.keys()) == ["SUSPICIOUS_FRAGMENT_PATTERN"]
        assert frag_login["SUSPICIOUS_FRAGMENT_PATTERN"].severity == "low"
