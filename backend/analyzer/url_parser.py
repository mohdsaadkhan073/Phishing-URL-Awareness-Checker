"""Generalized URL validation, safe normalization, and component extraction.

Security & Offline Guarantees:
- Never opens, crawls, or fetches user-submitted URLs.
- Never performs DNS lookups or follows redirects.
- Uses `tldextract` strictly offline via its bundled Public Suffix List snapshot
  (`suffix_list_urls=(), cache_dir=None, fallback_to_snapshot=True`).
- Uses `include_psl_private_domains=False` so multi-tenant hosting suffixes
  (e.g., `blogspot.com`, `herokuapp.com`) keep their apex as `registered_domain`
  and user-controlled prefixes in `subdomain`.
"""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import re
from typing import Optional
import unicodedata
from urllib.parse import parse_qsl, urlsplit, urlunsplit

import idna
import tldextract

from .models import ParsedURL

MAX_URL_LENGTH = 2048
MAX_HOSTNAME_LENGTH = 253
SUPPORTED_SCHEMES = frozenset({"http", "https"})

# Matches '%' not followed by two hexadecimal digits.
_INVALID_PERCENT_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")
# RFC 1123 / LDH hostname label (lowercase ASCII).
_ASCII_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
# Detects an explicit scheme prefix before authority/path/query/fragment delimiters.
_SCHEME_PREFIX_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):")

# Invisible zero-width and bidirectional override characters that can spoof displayed URLs.
_DISALLOWED_FORMAT_CHARS = frozenset(
    {
        "\u061c",
        "\u200b",
        "\u200c",
        "\u200d",
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2060",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
        "\ufeff",
    }
)

# Offline-only Public Suffix List extractor.
# Limitation: relies on the PSL snapshot bundled with the installed tldextract package
# and will not reflect newly added public suffixes until the package is updated.
_TLD_EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=(),
    cache_dir=None,
    fallback_to_snapshot=True,
    include_psl_private_domains=False,
)


class URLValidationError(ValueError):
    """Raised when a submitted URL fails syntactic or security validation."""


@dataclass(frozen=True)
class URLAnalysisContext:
    """Internal analysis context preserving parsed components without exposing secrets in API responses."""

    parsed: ParsedURL
    raw_userinfo: Optional[str]
    raw_query: str
    query_params: tuple[tuple[str, str], ...]
    raw_hostname: str
    is_private_ip: bool = False


def _validate_basic_input(raw_url: str) -> None:
    if not isinstance(raw_url, str):
        raise URLValidationError("URL must be a string.")
    if not raw_url or not raw_url.strip():
        raise URLValidationError("URL must not be empty or whitespace-only.")
    if len(raw_url) > MAX_URL_LENGTH:
        raise URLValidationError(
            f"URL exceeds maximum allowed length of {MAX_URL_LENGTH} characters."
        )
    for ch in raw_url:
        code = ord(ch)
        if code < 32 or code == 127 or unicodedata.category(ch) == "Cc":
            raise URLValidationError("URL must not contain control characters.")
        if ch in _DISALLOWED_FORMAT_CHARS:
            raise URLValidationError(
                "URL must not contain invisible or bidirectional formatting characters."
            )
        if ch.isspace():
            raise URLValidationError("URL must not contain unencoded whitespace.")
    if _INVALID_PERCENT_RE.search(raw_url):
        raise URLValidationError("URL contains malformed percent-encoding.")


def _validate_scheme_and_authority_prefix(raw_url: str) -> tuple[str, str]:
    scheme_match = _SCHEME_PREFIX_RE.match(raw_url)
    if not scheme_match:
        raise URLValidationError(
            "URL must include an explicit 'http://' or 'https://' scheme."
        )

    scheme = scheme_match.group(1).lower()
    if scheme not in SUPPORTED_SCHEMES:
        raise URLValidationError(
            f"Unsupported URL scheme '{scheme}'. Only HTTP and HTTPS are allowed."
        )

    remainder = raw_url[len(scheme_match.group(0)) :]
    if not remainder.startswith("//"):
        raise URLValidationError(
            "Malformed URL authority: HTTP/HTTPS URLs must include '//' after the scheme."
        )

    # Extract raw authority segment directly before path/query/fragment delimiters
    # so browsers' backslash quirks and multiple-@ ambiguities are caught explicitly.
    after_slashes = remainder[2:]
    authority_end = len(after_slashes)
    for delim in ("/", "?", "#"):
        idx = after_slashes.find(delim)
        if idx != -1 and idx < authority_end:
            authority_end = idx
    raw_authority = after_slashes[:authority_end]

    if "\\" in raw_authority:
        raise URLValidationError(
            "Malformed URL authority: backslashes are not permitted in the authority."
        )
    if not raw_authority:
        raise URLValidationError("URL is missing a valid hostname.")

    return scheme, raw_authority


def _split_authority(raw_authority: str) -> tuple[Optional[str], str]:
    at_count = raw_authority.count("@")
    if at_count > 1:
        raise URLValidationError(
            "Malformed URL authority: multiple '@' delimiters detected in authority."
        )
    if at_count == 1:
        userinfo, hostport = raw_authority.split("@", 1)
        if not hostport:
            raise URLValidationError("URL is missing a hostname after '@'.")
        return userinfo, hostport
    return None, raw_authority


def _parse_host_and_port(hostport: str) -> tuple[str, Optional[int], bool]:
    """Return (host_literal, port, is_bracketed_ipv6)."""
    if hostport.startswith("["):
        closing = hostport.find("]")
        if closing == -1:
            raise URLValidationError("Malformed IPv6 literal: missing closing ']'.")
        ipv6_inner = hostport[1:closing]
        if not ipv6_inner:
            raise URLValidationError("Malformed IPv6 literal: empty brackets.")
        rest = hostport[closing + 1 :]
        port: Optional[int] = None
        if rest:
            if not rest.startswith(":"):
                raise URLValidationError("Unexpected characters after IPv6 literal.")
            port = _parse_port(rest[1:])
        return ipv6_inner, port, True

    if "]" in hostport:
        raise URLValidationError("Malformed hostname: unmatched ']' character.")

    colon_count = hostport.count(":")
    if colon_count > 1:
        raise URLValidationError(
            "Malformed hostname: unbracketed IPv6 address or multiple ':' delimiters."
        )
    if colon_count == 1:
        host_part, port_str = hostport.split(":", 1)
        if not host_part:
            raise URLValidationError("URL is missing a hostname before ':port'.")
        port = _parse_port(port_str)
        return host_part, port, False

    return hostport, None, False


def _parse_port(port_str: str) -> int:
    if not port_str or not port_str.isdigit():
        raise URLValidationError("Invalid port: port must be a numeric value.")
    port = int(port_str)
    if port < 1 or port > 65535:
        raise URLValidationError("Invalid port: port must be between 1 and 65535.")
    return port


def _validate_and_normalize_hostname(
    raw_host: str, is_bracketed_ipv6: bool
) -> tuple[str, Optional[str], Optional[str], bool, Optional[int], bool, bool]:
    """Validate IP or domain hostname.

    Returns:
        (canonical_host, ascii_host, unicode_host, is_ip, ip_version, is_private_ip, has_trailing_dot)
    """
    if is_bracketed_ipv6:
        if "%" in raw_host:
            raise URLValidationError("IPv6 zone identifiers are not permitted in URLs.")
        try:
            ip_obj = ipaddress.IPv6Address(raw_host)
        except ipaddress.AddressValueError as exc:
            raise URLValidationError("Invalid IPv6 address in hostname.") from exc
        is_private = bool(
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
        return str(ip_obj), None, None, True, 6, is_private, False

    # Reject empty labels or malformed dot sequences.
    if raw_host.startswith(".") or ".." in raw_host:
        raise URLValidationError("Malformed hostname: empty domain label.")

    has_trailing_dot = raw_host.endswith(".") and len(raw_host) > 1
    # Normalize a single trailing root dot if present (e.g., "example.com.").
    candidate_host = raw_host[:-1] if has_trailing_dot else raw_host
    if not candidate_host or candidate_host == ".":
        raise URLValidationError("URL is missing a valid hostname.")

    # Detect IPv4 or malformed numeric/dotted-quad hostnames before domain parsing.
    if all(part.isdigit() for part in candidate_host.split(".")):
        if has_trailing_dot:
            raise URLValidationError("Malformed IPv4 address: trailing dot is not permitted.")
        try:
            ip_obj = ipaddress.IPv4Address(candidate_host)
        except ipaddress.AddressValueError as exc:
            raise URLValidationError("Invalid IPv4 address in hostname.") from exc
        is_private = bool(
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
        return str(ip_obj), None, None, True, 4, is_private, False

    # Convert domain hostname to lowercase ASCII via IDNA (UTS-46) and verify Unicode round-trip.
    try:
        ascii_bytes = idna.encode(candidate_host, uts46=True)
        ascii_host = ascii_bytes.decode("ascii").lower()
    except idna.IDNAError as exc:
        raise URLValidationError(f"Invalid internationalized or ASCII hostname: {exc}") from exc

    if len(ascii_host) > MAX_HOSTNAME_LENGTH:
        raise URLValidationError(
            f"Hostname exceeds maximum length of {MAX_HOSTNAME_LENGTH} characters."
        )

    labels = ascii_host.split(".")
    for label in labels:
        if not _ASCII_LABEL_RE.match(label):
            raise URLValidationError(
                f"Malformed hostname label '{label}'."
            )

    if labels[-1].isdigit():
        raise URLValidationError("Malformed hostname: top-level label cannot be numeric.")

    # Validate any punycode A-labels by decoding back to Unicode.
    try:
        unicode_host = idna.decode(ascii_host)
    except idna.IDNAError as exc:
        raise URLValidationError(f"Invalid punycode label in hostname: {exc}") from exc

    return ascii_host, ascii_host, unicode_host, False, None, False, has_trailing_dot


def _build_normalized_url(
    scheme: str,
    userinfo: Optional[str],
    canonical_host: str,
    is_ipv6: bool,
    port: Optional[int],
    path: str,
    query: str,
    fragment: str,
) -> str:
    host_for_netloc = f"[{canonical_host}]" if is_ipv6 else canonical_host
    default_port = 80 if scheme == "http" else 443
    include_port = port is not None and port != default_port
    hostport = f"{host_for_netloc}:{port}" if include_port else host_for_netloc
    if userinfo is not None:
        safe_userinfo = (
            f"{userinfo.split(':', 1)[0]}:***" if ":" in userinfo else "***"
        )
        netloc = f"{safe_userinfo}@{hostport}"
    else:
        netloc = hostport
    normalized_path = path if path else "/"
    return urlunsplit((scheme, netloc, normalized_path, query, fragment))


def extract_registered_domain(hostname: str) -> Optional[str]:
    """Extract the registered domain from a hostname using the offline PSL snapshot."""
    if not hostname:
        return None
    extracted = _TLD_EXTRACTOR(hostname.lower())
    if extracted.suffix and extracted.domain:
        return f"{extracted.domain}.{extracted.suffix}"
    return None


def parse_and_validate_url(raw_url: str) -> URLAnalysisContext:
    """Validate and parse an HTTP/HTTPS URL into structured components without network access."""
    _validate_basic_input(raw_url)
    scheme, raw_authority = _validate_scheme_and_authority_prefix(raw_url)
    userinfo, hostport = _split_authority(raw_authority)
    raw_host, port, is_bracketed_ipv6 = _parse_host_and_port(hostport)

    (
        canonical_host,
        ascii_host,
        unicode_host,
        is_ip_address,
        ip_version,
        is_private_ip,
        has_trailing_dot,
    ) = _validate_and_normalize_hostname(raw_host, is_bracketed_ipv6)

    split_result = urlsplit(raw_url)
    path = split_result.path if split_result.path else "/"
    raw_query = split_result.query or ""
    fragment = split_result.fragment if split_result.fragment != "" else None

    query_pairs = tuple(parse_qsl(raw_query, keep_blank_values=True))
    query_param_names = list(dict.fromkeys(name for name, _ in query_pairs))

    registered_domain: Optional[str] = None
    public_suffix: Optional[str] = None
    subdomain: Optional[str] = None

    if not is_ip_address:
        extracted = _TLD_EXTRACTOR(canonical_host)
        if extracted.suffix and extracted.domain:
            registered_domain = f"{extracted.domain}.{extracted.suffix}"
            public_suffix = extracted.suffix
        subdomain = extracted.subdomain if extracted.subdomain else None

    normalized_url = _build_normalized_url(
        scheme=scheme,
        userinfo=userinfo,
        canonical_host=canonical_host,
        is_ipv6=(ip_version == 6),
        port=port,
        path=path,
        query=raw_query,
        fragment=split_result.fragment or "",
    )

    parsed = ParsedURL(
        original_url=raw_url,
        normalized_url=normalized_url,
        scheme=scheme,
        hostname=canonical_host,
        ascii_hostname=ascii_host,
        unicode_hostname=unicode_host,
        registered_domain=registered_domain,
        public_suffix=public_suffix,
        subdomain=subdomain,
        port=port,
        path=path,
        query_parameter_names=query_param_names,
        fragment=fragment,
        url_length=len(raw_url),
        is_ip_address=is_ip_address,
        ip_version=ip_version,
        has_credentials=(userinfo is not None),
        has_trailing_dot=has_trailing_dot,
    )

    return URLAnalysisContext(
        parsed=parsed,
        raw_userinfo=userinfo,
        raw_query=raw_query,
        query_params=query_pairs,
        raw_hostname=raw_host,
        is_private_ip=is_private_ip,
    )
