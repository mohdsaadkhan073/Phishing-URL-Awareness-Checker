"""Comprehensive unit tests for generalized URL validation, normalization, and parsing."""

import pytest

from backend.analyzer.url_parser import (
    MAX_URL_LENGTH,
    URLValidationError,
    parse_and_validate_url,
)


class TestOrdinaryURLs:
    """8.1 Ordinary domain structure and component extraction."""

    @pytest.mark.parametrize(
        "url, expected_host, expected_reg, expected_sub, expected_suffix",
        [
            ("https://example.com", "example.com", "example.com", None, "com"),
            ("https://www.wikipedia.org", "www.wikipedia.org", "wikipedia.org", "www", "org"),
            ("https://sub.example.com", "sub.example.com", "example.com", "sub", "com"),
            ("https://a.b.c.example.com", "a.b.c.example.com", "example.com", "a.b.c", "com"),
            ("https://example.co.uk", "example.co.uk", "example.co.uk", None, "co.uk"),
            ("https://sub.service.gov.uk", "sub.service.gov.uk", "service.gov.uk", "sub", "gov.uk"),
        ],
    )
    def test_domain_and_public_suffix_extraction(
        self, url, expected_host, expected_reg, expected_sub, expected_suffix
    ):
        ctx = parse_and_validate_url(url)
        assert ctx.parsed.original_url == url
        assert ctx.parsed.scheme == "https"
        assert ctx.parsed.hostname == expected_host
        assert ctx.parsed.registered_domain == expected_reg
        assert ctx.parsed.subdomain == expected_sub
        assert ctx.parsed.public_suffix == expected_suffix
        assert ctx.parsed.is_ip_address is False
        assert ctx.parsed.has_credentials is False

    def test_ports_paths_queries_and_fragments(self):
        url = "https://example.com:8443/account/login?next=dashboard&tab=security#section-2"
        ctx = parse_and_validate_url(url)
        assert ctx.parsed.port == 8443
        assert ctx.parsed.path == "/account/login"
        assert ctx.parsed.query_parameter_names == ["next", "tab"]
        assert ctx.parsed.fragment == "section-2"
        assert ctx.parsed.url_length == len(url)
        assert ":8443" in ctx.parsed.normalized_url

    def test_default_port_omitted_in_normalized_url(self):
        url = "HTTPS://WWW.Example.COM:443"
        ctx = parse_and_validate_url(url)
        assert ctx.parsed.original_url == url
        assert ctx.parsed.scheme == "https"
        assert ctx.parsed.hostname == "www.example.com"
        assert ctx.parsed.port == 443
        assert ctx.parsed.path == "/"
        assert ctx.parsed.normalized_url == "https://www.example.com/"

    def test_long_path_and_encoded_characters(self):
        url = "https://docs.example.org/v2/guide/getting%20started/overview?ref=portal"
        ctx = parse_and_validate_url(url)
        assert ctx.parsed.path == "/v2/guide/getting%20started/overview"
        assert ctx.parsed.query_parameter_names == ["ref"]

    def test_single_label_local_hostname(self):
        ctx = parse_and_validate_url("http://localhost:3000/dashboard")
        assert ctx.parsed.hostname == "localhost"
        assert ctx.parsed.registered_domain is None
        assert ctx.parsed.public_suffix is None
        assert ctx.parsed.subdomain is None
        assert ctx.parsed.port == 3000


class TestIPAddresses:
    """8.2 IPv4 and IPv6 parsing and validation."""

    def test_private_ipv4_with_path(self):
        ctx = parse_and_validate_url("http://192.168.1.1/login")
        assert ctx.parsed.is_ip_address is True
        assert ctx.parsed.ip_version == 4
        assert ctx.parsed.hostname == "192.168.1.1"
        assert ctx.parsed.registered_domain is None
        assert ctx.parsed.subdomain is None
        assert ctx.parsed.public_suffix is None
        assert ctx.is_private_ip is True

    def test_public_ipv4_with_port(self):
        ctx = parse_and_validate_url("https://93.184.216.34:8080/portal")
        assert ctx.parsed.is_ip_address is True
        assert ctx.parsed.ip_version == 4
        assert ctx.parsed.port == 8080
        assert ctx.is_private_ip is False

    def test_ipv6_literal_with_path_and_port(self):
        ctx = parse_and_validate_url("http://[2001:0db8::1]:8080/login")
        assert ctx.parsed.is_ip_address is True
        assert ctx.parsed.ip_version == 6
        assert ctx.parsed.hostname == "2001:db8::1"
        assert ctx.parsed.port == 8080
        assert ctx.parsed.normalized_url == "http://[2001:db8::1]:8080/login"

    @pytest.mark.parametrize(
        "invalid_ip_url",
        [
            "http://999.999.999.999/login",
            "http://192.168.1.256/login",
            "http://192.168.1/login",
            "http://0177.0.0.1/login",
            "http://[2001:db8:::1]/login",
            "http://2001:db8::1/login",
            "http://[fe80::1%eth0]/login",
        ],
    )
    def test_invalid_ip_representations_rejected(self, invalid_ip_url):
        with pytest.raises(URLValidationError):
            parse_and_validate_url(invalid_ip_url)


class TestInternationalizedDomains:
    """8.3 Unicode, Punycode, mixed case, and invalid IDNA labels."""

    def test_unicode_hostname_encodes_to_ascii_idna(self):
        ctx = parse_and_validate_url("https://münchen.de/über-uns")
        assert ctx.parsed.ascii_hostname == "xn--mnchen-3ya.de"
        assert ctx.parsed.unicode_hostname == "münchen.de"
        assert ctx.parsed.registered_domain == "xn--mnchen-3ya.de"
        assert ctx.parsed.path == "/über-uns"

    def test_punycode_hostname_decodes_safely(self):
        ctx = parse_and_validate_url("https://xn--example-domain.com")
        assert ctx.parsed.ascii_hostname == "xn--example-domain.com"
        assert ctx.parsed.unicode_hostname is not None
        assert ctx.parsed.registered_domain == "xn--example-domain.com"

    def test_mixed_case_hostname_normalized(self):
        ctx = parse_and_validate_url("https://Sub.EXAMPLE.Com/Path")
        assert ctx.parsed.hostname == "sub.example.com"
        assert ctx.parsed.registered_domain == "example.com"
        assert ctx.parsed.subdomain == "sub"
        assert ctx.parsed.normalized_url == "https://sub.example.com/Path"

    @pytest.mark.parametrize(
        "invalid_idn_url",
        [
            "https://xn--.com",
            "https://xn--invalid---.com",
        ],
    )
    def test_invalid_idna_labels_rejected(self, invalid_idn_url):
        with pytest.raises(URLValidationError):
            parse_and_validate_url(invalid_idn_url)


class TestAuthorityAndDelimiters:
    """8.4 Authority credentials vs path/query '@' handling and port checks."""

    def test_credentials_in_authority(self):
        ctx = parse_and_validate_url("https://user:password@example.com/login")
        assert ctx.parsed.has_credentials is True
        assert ctx.parsed.hostname == "example.com"
        assert ctx.parsed.registered_domain == "example.com"
        assert ctx.raw_userinfo == "user:password"

    def test_at_in_path_is_not_credentials(self):
        ctx = parse_and_validate_url("https://example.com/a@b")
        assert ctx.parsed.has_credentials is False
        assert ctx.parsed.hostname == "example.com"
        assert ctx.parsed.path == "/a@b"

    def test_percent_encoded_at_in_path_is_not_credentials(self):
        ctx = parse_and_validate_url("https://example.com/%40account")
        assert ctx.parsed.has_credentials is False
        assert ctx.parsed.path == "/%40account"

    def test_at_in_query_is_not_credentials(self):
        ctx = parse_and_validate_url("https://example.com/search?email=alice@example.org")
        assert ctx.parsed.has_credentials is False
        assert ctx.parsed.query_parameter_names == ["email"]

    @pytest.mark.parametrize(
        "bad_authority_url",
        [
            "https://a@b@example.com",
            "https://evil.com\\@example.com",
            "https://example.com:",
            "https://example.com:abc",
            "https://example.com:0",
            "https://example.com:65536",
            "https://user:pass@/path",
        ],
    )
    def test_malformed_authority_or_ports_rejected(self, bad_authority_url):
        with pytest.raises(URLValidationError):
            parse_and_validate_url(bad_authority_url)


class TestMalformedInputs:
    """8.6 Malformed, unsafe, oversized, and unsupported inputs."""

    @pytest.mark.parametrize(
        "bad_url",
        [
            "",
            "   ",
            "\t\n",
            "example.com",
            "www.wikipedia.org/wiki/Main_Page",
            "http:example.com",
            "https://",
            "https:///path",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "data:text/html,<script>alert(1)</script>",
            "ftp://files.example.com/archive.zip",
            "https://[2001:db8::1/login",
            "https://example.com/hello world",
            "https://example.com/line\nbreak",
            "https://example.com/\x00null",
            "https://example.com/%ZZ",
            "https://example.com/path%2",
            "https://.example.com",
            "https://example..com",
            "https://-badlabel.com",
            "https://a_b.example.com",
        ],
    )
    def test_malformed_or_unsupported_urls_rejected(self, bad_url):
        with pytest.raises(URLValidationError):
            parse_and_validate_url(bad_url)

    def test_oversized_url_rejected(self):
        oversized = "https://example.com/" + ("a" * MAX_URL_LENGTH)
        with pytest.raises(URLValidationError):
            parse_and_validate_url(oversized)

    @pytest.mark.parametrize(
        "bidi_or_invisible_url",
        [
            "https://example.com/login/\u202efdp.exe",
            "https://example.com/\u200blogin",
            "https://example.com/?q=\u2066redirect",
        ],
    )
    def test_bidi_and_invisible_format_chars_rejected(self, bidi_or_invisible_url):
        with pytest.raises(URLValidationError, match="invisible or bidirectional"):
            parse_and_validate_url(bidi_or_invisible_url)

    def test_single_token_userinfo_masked_in_normalized_url(self):
        ctx = parse_and_validate_url("https://ghp_SecretTokenOnly@example.com/repo")
        assert ctx.parsed.has_credentials is True
        assert ctx.parsed.normalized_url == "https://***@example.com/repo"
        assert "ghp_SecretTokenOnly" not in ctx.parsed.normalized_url


class TestFragmentAndTrailingDotEdgeCases:
    """RFC 3986 fragment separation, trailing dots, single-label hosts, and invalid cases."""

    def test_fragment_never_leaks_into_hostname_for_case_a_and_case_b(self):
        case_a = parse_and_validate_url("https://hello.secure.login.xyz")
        assert case_a.parsed.hostname == "hello.secure.login.xyz"
        assert case_a.parsed.registered_domain == "login.xyz"
        assert case_a.parsed.subdomain == "hello.secure"
        assert case_a.parsed.fragment is None
        assert case_a.parsed.has_trailing_dot is False

        case_b = parse_and_validate_url("https://hello.secure.#login.xyz")
        assert case_b.raw_hostname == "hello.secure."
        assert case_b.parsed.hostname == "hello.secure"
        assert case_b.parsed.registered_domain == "hello.secure"
        assert case_b.parsed.subdomain is None
        assert case_b.parsed.public_suffix == "secure"
        assert case_b.parsed.fragment == "login.xyz"
        assert case_b.parsed.has_trailing_dot is True

    @pytest.mark.parametrize(
        "url, exp_host, exp_path, exp_params, exp_frag, exp_trail",
        [
            ("https://example.com/#login", "example.com", "/", [], "login", False),
            ("https://example.com/page#section", "example.com", "/page", [], "section", False),
            ("https://example.com/?next=/login#section", "example.com", "/", ["next"], "section", False),
            ("https://example.com/#", "example.com", "/", [], None, False),
            ("https://example.com/path##fragment", "example.com", "/path", [], "#fragment", False),
            ("https://example.com.", "example.com", "/", [], None, True),
            ("https://example", "example", "/", [], None, False),
        ],
    )
    def test_fragment_and_hostname_edge_cases(
        self, url, exp_host, exp_path, exp_params, exp_frag, exp_trail
    ):
        ctx = parse_and_validate_url(url)
        assert ctx.parsed.hostname == exp_host
        assert ctx.parsed.path == exp_path
        assert ctx.parsed.query_parameter_names == exp_params
        assert ctx.parsed.fragment == exp_frag
        assert ctx.parsed.has_trailing_dot is exp_trail

    @pytest.mark.parametrize(
        "bad_url",
        [
            "http://192.168.1.1.",
            "https://example.com/#bad space",
            "https://example.com/#bad%ZZ",
            "https://hello\u3002secure\u3002#login.xyz",
        ],
    )
    def test_invalid_fragment_and_trailing_dot_variants_rejected(self, bad_url):
        with pytest.raises(URLValidationError):
            parse_and_validate_url(bad_url)
