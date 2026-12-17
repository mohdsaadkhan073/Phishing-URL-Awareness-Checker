"""Modular, plain-language explanation and recommendation engine.

Translates technical `Finding` objects and advisory `MLAssessment` outputs into
understandable explanations and practical safe-browsing precautions without
inventing evidence, naming unverified organizations, or claiming guaranteed detection.
"""

from __future__ import annotations

import math
from typing import TYPE_CHECKING, Callable, Optional

from .models import (
    ExplanationItem,
    Finding,
    MLAssessment,
    MLExplanation,
    ReputationStats,
    ReputationStatus,
    RiskAssessment,
)

if TYPE_CHECKING:
    from backend.intelligence.reputation import ReputationLookupResult

ExplanationBuilder = Callable[[Finding, int], ExplanationItem]


def _build_ip_hostname_explanation(finding: Finding, score_pts: int) -> ExplanationItem:
    ev = finding.evidence or {}
    is_private = bool(ev.get("is_private"))
    ip_ver = ev.get("ip_version")
    ip_label = f"IPv{ip_ver}" if ip_ver else "IP"
    if is_private:
        return ExplanationItem(
            rule_id=finding.rule_id,
            title="Local or private network address used instead of a domain",
            importance=finding.severity,
            what_was_detected=(
                f"The address points directly to a private/local {ip_label} number rather than "
                "a standard website domain name."
            ),
            why_suspicious=(
                "Private IP addresses are normal for home routers or local developer tools, "
                "but public companies and services use registered domain names."
            ),
            what_to_be_careful_about=(
                "Only proceed if you intentionally opened a local device or internal tool."
            ),
            score_contribution=score_pts,
        )
    return ExplanationItem(
        rule_id=finding.rule_id,
        title="Numeric IP address used instead of a website name",
        importance=finding.severity,
        what_was_detected=(
            f"The link uses a raw public {ip_label} address rather than a registered domain name."
        ),
        why_suspicious=(
            "Public websites almost always use recognizable domain names. Raw IP links make it "
            "much harder for visitors to tell who operates the server."
        ),
        what_to_be_careful_about=(
            "Do not enter passwords, one-time codes, or payment details on a public IP address link."
        ),
        score_contribution=score_pts,
    )


def _build_authority_userinfo_explanation(
    finding: Finding, score_pts: int
) -> ExplanationItem:
    ev = finding.evidence or {}
    dest = ev.get("destination_hostname")
    dest_clause = f" ('{dest}')" if dest else ""
    return ExplanationItem(
        rule_id=finding.rule_id,
        title="Misleading '@' sign in the website address",
        importance=finding.severity,
        what_was_detected=(
            f"The address includes an '@' symbol before the real destination host{dest_clause}."
        ),
        why_suspicious=(
            "In web addresses, text before '@' is treated as login info and browsers actually "
            "connect to the domain after '@'. Attackers sometimes put a familiar name before '@' "
            "to disguise where the link goes."
        ),
        what_to_be_careful_about=(
            "Avoid links using '@' before the domain name and go to the expected site directly."
        ),
        score_contribution=score_pts,
    )


def _build_excessive_subdomains_explanation(
    finding: Finding, score_pts: int
) -> ExplanationItem:
    ev = finding.evidence or {}
    reg = ev.get("registered_domain")
    sub_cnt = ev.get("subdomain_count")
    count_text = f"{sub_cnt} subdomain levels" if sub_cnt else "multiple subdomain levels"
    reg_text = f" before '{reg}'" if reg else ""
    return ExplanationItem(
        rule_id=finding.rule_id,
        title="Multiple subdomains in the website address",
        importance=finding.severity,
        what_was_detected=(
            f"The host name contains {count_text}{reg_text}."
        ),
        why_suspicious=(
            "Large services and cloud platforms legitimately use multiple subdomains, so this is "
            "not proof of phishing. However, attackers also chain subdomains to push the real "
            "registered domain further to the right."
        ),
        what_to_be_careful_about=(
            (
                f"Check the main domain immediately before the ending (such as '{reg}') rather than "
                if reg
                else "Check the main registered domain immediately before the ending rather than "
            )
            + "relying on the words at the far left."
        ),
        score_contribution=score_pts,
    )


def _build_brand_impersonation_explanation(
    finding: Finding, score_pts: int
) -> ExplanationItem:
    ev = finding.evidence or {}
    brand = ev.get("matched_brand")
    matched_token = ev.get("matched_token")
    reg = ev.get("registered_domain")
    location = ev.get("location", "hostname")
    match_type = ev.get("match_type", "similar")
    lure_tokens = ev.get("matched_lure_tokens") or []
    brand_clause = f"'{brand}'" if brand else "a recognized brand"
    token_clause = f" ('{matched_token}')" if matched_token and matched_token != brand else ""
    reg_clause = f"'{reg}'" if reg else "an unrelated domain"
    loc_text = "subdomain" if location == "subdomain" else "domain name"
    lure_clause = (
        f" alongside security/account terms ({', '.join(lure_tokens)})"
        if lure_tokens
        else ""
    )
    return ExplanationItem(
        rule_id=finding.rule_id,
        title=f"Possible {brand or 'brand'} lookalike wording in {loc_text}",
        importance=finding.severity,
        what_was_detected=(
            f"The {loc_text} contains wording resembling {brand_clause}{token_clause} "
            f"({match_type.replace('_', ' ')}){lure_clause}, while the actual registered "
            f"domain is {reg_clause}."
        ),
        why_suspicious=(
            "Phishing links frequently place familiar brand names inside subdomains or use slight "
            "misspellings so a link looks official at a quick glance."
        ),
        what_to_be_careful_about=(
            "Do not sign in through this link. Open a new browser tab and navigate to the "
            "organization's official website via a trusted bookmark or search."
        ),
        score_contribution=score_pts,
    )


def _build_hostname_lure_explanation(
    finding: Finding, score_pts: int
) -> ExplanationItem:
    ev = finding.evidence or {}
    tokens = ev.get("matched_lure_tokens") or []
    reg = ev.get("registered_domain")
    token_text = ", ".join(tokens) if tokens else "account/security terms"
    return ExplanationItem(
        rule_id=finding.rule_id,
        title="Security or account wording stacked in the domain name",
        importance=finding.severity,
        what_was_detected=(
            f"Multiple account or security terms ({token_text}) appear inside the host name"
            + (f" for '{reg}'." if reg else ".")
        ),
        why_suspicious=(
            "Even when no known brand name is present, combining words like login, security, "
            "and verification in a domain name is a common way to create false urgency."
        ),
        what_to_be_careful_about=(
            "Confirm who actually operates the website before sharing any account details."
        ),
        score_contribution=score_pts,
    )


def _build_punycode_idn_explanation(finding: Finding, score_pts: int) -> ExplanationItem:
    ev = finding.evidence or {}
    u_host = ev.get("unicode_hostname")
    a_host = ev.get("ascii_hostname")
    is_homograph = finding.rule_id == "PUNYCODE_HOMOGRAPH_RISK"
    if is_homograph:
        return ExplanationItem(
            rule_id=finding.rule_id,
            title="Mixed-alphabet lookalike characters in domain name",
            importance=finding.severity,
            what_was_detected=(
                f"The domain '{a_host or ''}' decodes to '{u_host or ''}' and mixes characters "
                "from different alphabets (such as Latin and Cyrillic) in the same label."
            ),
            why_suspicious=(
                "Characters from different alphabets can look nearly identical on screen, which "
                "can make an imitation domain appear identical to a legitimate one."
            ),
            what_to_be_careful_about=(
                "Avoid entering sensitive details and visit the intended service via a saved bookmark."
            ),
            score_contribution=score_pts,
        )
    return ExplanationItem(
        rule_id=finding.rule_id,
        title="Internationalized (punycode) domain name",
        importance=finding.severity,
        what_was_detected=(
            f"The domain uses punycode ('{a_host or ''}', shown as '{u_host or ''}'), which "
            "allows non-English characters in web addresses."
        ),
        why_suspicious=(
            "Internationalized domains are completely legitimate in many languages, though they "
            "can occasionally be used to register visually similar lookalike names."
        ),
        what_to_be_careful_about=(
            "Verify that the website name matches the organization you expect."
        ),
        score_contribution=score_pts,
    )


def _build_url_length_explanation(finding: Finding, score_pts: int) -> ExplanationItem:
    ev = finding.evidence or {}
    length = ev.get("url_length")
    len_text = f" ({length} characters)" if length else ""
    return ExplanationItem(
        rule_id=finding.rule_id,
        title=finding.title,
        importance=finding.severity,
        what_was_detected=f"This web address is longer than typical links{len_text}.",
        why_suspicious=(
            "Long addresses are often completely harmless (such as search, analytics, or cloud links), "
            "but long strings can also push the real domain out of view on small screens."
        ),
        what_to_be_careful_about=(
            "Scroll to the beginning of the address and confirm the main domain name."
        ),
        score_contribution=score_pts,
    )


def _build_http_explanation(finding: Finding, score_pts: int) -> ExplanationItem:
    return ExplanationItem(
        rule_id=finding.rule_id,
        title="Unencrypted connection (HTTP instead of HTTPS)",
        importance=finding.severity,
        what_was_detected="The link starts with 'http://' rather than 'https://'.",
        why_suspicious=(
            "Information sent over HTTP is not encrypted in transit. While using HTTP does not "
            "prove a site is phishing (and HTTPS does not guarantee a site is safe), login "
            "and payment pages should use HTTPS."
        ),
        what_to_be_careful_about=(
            "Never enter passwords, bank details, or one-time codes on an HTTP page."
        ),
        score_contribution=score_pts,
    )


def _build_shortener_explanation(finding: Finding, score_pts: int) -> ExplanationItem:
    ev = finding.evidence or {}
    dom = ev.get("shortener_domain")
    dom_text = f" ('{dom}')" if dom else ""
    return ExplanationItem(
        rule_id=finding.rule_id,
        title="Shortened link hides the final destination",
        importance=finding.severity,
        what_was_detected=f"The address uses a URL-shortening service{dom_text}.",
        why_suspicious=(
            "Shortened links are widely used on social media, but they conceal the real website "
            "until visited. This checker never follows redirects, so the final destination is unknown."
        ),
        what_to_be_careful_about=(
            "Avoid opening unexpected shortened links unless you trust the sender."
        ),
        score_contribution=score_pts,
    )


def _build_unusual_tld_explanation(finding: Finding, score_pts: int) -> ExplanationItem:
    ev = finding.evidence or {}
    suffix = ev.get("public_suffix")
    suffix_text = f"'.{suffix}'" if suffix else "an uncommon ending"
    return ExplanationItem(
        rule_id=finding.rule_id,
        title="Less common domain ending",
        importance=finding.severity,
        what_was_detected=f"The website ends with {suffix_text}.",
        why_suspicious=(
            "Many legitimate projects use newer domain endings, so an ending alone never proves "
            "phishing. However, low-cost extensions are frequently seen in short-lived campaigns."
        ),
        what_to_be_careful_about=(
            "Double-check who owns the site before trusting it with personal information."
        ),
        score_contribution=score_pts,
    )


def _build_path_or_query_explanation(finding: Finding, score_pts: int) -> ExplanationItem:
    ev = finding.evidence or {}
    ext_redirects = ev.get("external_redirect_params") or []
    sens_params = ev.get("sensitive_param_names") or []
    path_terms = ev.get("path_keywords") or []
    double_enc = bool(ev.get("double_encoded_query"))

    if ext_redirects or sens_params or double_enc:
        details: list[str] = []
        if ext_redirects:
            details.append(
                f"a parameter ({', '.join(ext_redirects)}) referencing another website"
            )
        if sens_params:
            details.append(
                f"sensitive parameter name(s) ({', '.join(sens_params)}) in the web address"
            )
        if double_enc:
            details.append("heavily encoded characters in the query string")
        if path_terms:
            details.append(f"account wording ({', '.join(path_terms)}) in the path")
        return ExplanationItem(
            rule_id=finding.rule_id,
            title="Redirect or sensitive parameters in the link",
            importance=finding.severity,
            what_was_detected="The link contains " + " and ".join(details) + ".",
            why_suspicious=(
                "Legitimate sign-in flows sometimes use redirects, but attackers also hide "
                "third-party redirect targets or encoded data inside query parameters."
            ),
            what_to_be_careful_about=(
                "Check both the main domain and any destination address inside the link before signing in."
            ),
            score_contribution=score_pts,
        )

    terms_text = ", ".join(path_terms) if path_terms else "account or login terms"
    return ExplanationItem(
        rule_id=finding.rule_id,
        title="Login or account wording in the page path",
        importance=finding.severity,
        what_was_detected=f"The path includes common account wording ({terms_text}).",
        why_suspicious=(
            "Normal websites use paths like '/login' and '/account' every day. This is only a "
            "reminder to verify the domain because attackers also mimic login pages."
        ),
        what_to_be_careful_about=(
            "Confirm you are on the genuine domain before typing a username or password."
        ),
        score_contribution=score_pts,
    )


def _build_trailing_dot_explanation(
    finding: Finding, score_pts: int
) -> ExplanationItem:
    ev = finding.evidence or {}
    raw_host = ev.get("raw_hostname") or ""
    norm_host = ev.get("normalized_hostname") or ""
    dot_before_frag = bool(ev.get("dot_before_fragment"))
    if dot_before_frag:
        return ExplanationItem(
            rule_id=finding.rule_id,
            title="Trailing dot hostname before '#' fragment delimiter",
            importance=finding.severity,
            what_was_detected=(
                f"The hostname '{raw_host}' ends with a trailing dot immediately before '#', "
                f"meaning the browser actually connects to '{norm_host}' and treats everything "
                "after '#' only as a local fragment."
            ),
            why_suspicious=(
                "Placing a trailing dot right before '#' with no '/' separator can visually mimic "
                "a continuous domain name while truncating the true destination host."
            ),
            what_to_be_careful_about=(
                f"Check only the destination host before '#' ('{norm_host}') and confirm you trust it."
            ),
            score_contribution=score_pts,
        )
    return ExplanationItem(
        rule_id=finding.rule_id,
        title="Trailing root dot in website hostname",
        importance=finding.severity,
        what_was_detected=(
            f"The hostname '{raw_host}' ended with a trailing dot (normalized to '{norm_host}')."
        ),
        why_suspicious=(
            "A trailing dot is technically valid DNS root syntax, but it is rarely used in ordinary "
            "web links and can create visual or parsing ambiguity."
        ),
        what_to_be_careful_about=(
            "Confirm the normalized domain name matches the organization you intended to visit."
        ),
        score_contribution=score_pts,
    )


def _build_single_label_explanation(
    finding: Finding, score_pts: int
) -> ExplanationItem:
    ev = finding.evidence or {}
    host = ev.get("hostname") or "the hostname"
    return ExplanationItem(
        rule_id=finding.rule_id,
        title="Single-label hostname with no public domain ending",
        importance=finding.severity,
        what_was_detected=(
            f"The destination host '{host}' does not contain a domain dot or public suffix."
        ),
        why_suspicious=(
            "Public Internet websites require a registered domain ending such as '.com' or '.org'. "
            "Single-label names only resolve in local networks or unusual environments."
        ),
        what_to_be_careful_about=(
            "Verify whether you expected a local or internal resource before proceeding."
        ),
        score_contribution=score_pts,
    )


def _build_fragment_pattern_explanation(
    finding: Finding, score_pts: int
) -> ExplanationItem:
    ev = finding.evidence or {}
    dest = ev.get("destination_hostname") or "the destination host"
    lure_terms = ev.get("fragment_lure_terms") or []
    domain_tokens = ev.get("fragment_domain_tokens") or []
    if finding.severity in ("medium", "high") or domain_tokens or ev.get("has_embedded_url"):
        return ExplanationItem(
            rule_id=finding.rule_id,
            title="Domain-like or URL wording inside the '#' fragment",
            importance=finding.severity,
            what_was_detected=(
                f"Text after '#' contains domain-like or URL wording ({', '.join(domain_tokens or lure_terms or ['fragment content'])}), "
                f"while the actual destination host remains '{dest}'."
            ),
            why_suspicious=(
                "Fragment text after '#' stays in the browser and never changes the destination server, "
                "but placing familiar domain names or login words after '#' can mislead readers."
            ),
            what_to_be_careful_about=(
                f"Ignore domain names placed after '#' and verify '{dest}' directly."
            ),
            score_contribution=score_pts,
        )
    terms_text = ", ".join(lure_terms) if lure_terms else "account or login terms"
    return ExplanationItem(
        rule_id=finding.rule_id,
        title="Account or login wording in the '#' fragment",
        importance=finding.severity,
        what_was_detected=(
            f"The '#' fragment contains common account wording ({terms_text})."
        ),
        why_suspicious=(
            "Single-page web apps legitimately use hash routes such as '#login'. This note is a "
            "contextual reminder that the actual destination domain is before '#', not inside it."
        ),
        what_to_be_careful_about=(
            f"Confirm you are on the genuine domain ('{dest}') before entering credentials."
        ),
        score_contribution=score_pts,
    )


def _build_generic_explanation(finding: Finding, score_pts: int) -> ExplanationItem:
    """Safe fallback for unknown or future rule IDs without fabricating details."""
    return ExplanationItem(
        rule_id=finding.rule_id,
        title=finding.title,
        importance=finding.severity,
        what_was_detected=finding.description,
        why_suspicious=(
            "This characteristic was flagged by a static heuristic check; a single indicator "
            "does not confirm that a website is malicious."
        ),
        what_to_be_careful_about=finding.recommendation,
        score_contribution=score_pts,
    )


EXPLANATION_BUILDERS: dict[str, ExplanationBuilder] = {
    "IP_HOSTNAME": _build_ip_hostname_explanation,
    "AUTHORITY_USERINFO": _build_authority_userinfo_explanation,
    "EXCESSIVE_SUBDOMAINS": _build_excessive_subdomains_explanation,
    "POTENTIAL_BRAND_IMPERSONATION": _build_brand_impersonation_explanation,
    "HOSTNAME_SECURITY_LURE": _build_hostname_lure_explanation,
    "PUNYCODE_IDN": _build_punycode_idn_explanation,
    "PUNYCODE_HOMOGRAPH_RISK": _build_punycode_idn_explanation,
    "UNUSUALLY_LONG_URL": _build_url_length_explanation,
    "EXTREMELY_LONG_URL": _build_url_length_explanation,
    "INSECURE_HTTP_SCHEME": _build_http_explanation,
    "URL_SHORTENER": _build_shortener_explanation,
    "UNUSUAL_TLD": _build_unusual_tld_explanation,
    "SUSPICIOUS_PATH_OR_QUERY": _build_path_or_query_explanation,
    "TRAILING_DOT_HOSTNAME": _build_trailing_dot_explanation,
    "SINGLE_LABEL_HOSTNAME": _build_single_label_explanation,
    "SUSPICIOUS_FRAGMENT_PATTERN": _build_fragment_pattern_explanation,
}


def build_explanations(
    findings: list[Finding],
    per_rule_points: dict[str, int] | None = None,
) -> list[ExplanationItem]:
    """Generate plain-language explanations for every finding via the modular registry."""
    points_map = per_rule_points or {}
    explanations: list[ExplanationItem] = []
    for finding in findings:
        pts = points_map.get(finding.rule_id, 0)
        builder = EXPLANATION_BUILDERS.get(finding.rule_id, _build_generic_explanation)
        explanations.append(builder(finding, pts))
    return explanations


def explain_ml_assessment(
    ml_assessment: Optional[MLAssessment],
    ml_score_contribution: int = 0,
) -> MLExplanation:
    """Translate the advisory ML assessment state into clear, non-misleading language."""
    if ml_assessment is None:
        return MLExplanation(
            status="not_provided",
            signal_band="not_provided",
            summary="No machine-learning assessment was included for this analysis.",
            interpretation=(
                "Only deterministic static URL checks were evaluated. Absence of an ML score "
                "does not imply the website is safe or unsafe."
            ),
            score_contribution=0,
        )

    if ml_assessment.status != "available" or ml_assessment.phishing_likelihood is None:
        return MLExplanation(
            status="unavailable",
            signal_band="unavailable",
            summary=(
                "The offline machine-learning classifier could not be used for this check "
                "(model artifact missing or invalid)."
            ),
            interpretation=(
                "Static rule checks still ran normally. An unavailable ML model is neither a "
                "clean result nor a phishing warning."
            ),
            score_contribution=0,
        )

    prob = ml_assessment.phishing_likelihood
    threshold = ml_assessment.threshold if ml_assessment.threshold is not None else 0.56
    if not math.isfinite(prob) or prob < 0.0 or prob > 1.0 or not math.isfinite(threshold):
        return MLExplanation(
            status="unavailable",
            signal_band="unavailable",
            summary=(
                "The offline machine-learning classifier could not produce a valid score for this check."
            ),
            interpretation=(
                "Static rule checks still ran normally. An unavailable ML model is neither a "
                "clean result nor a phishing warning."
            ),
            score_contribution=0,
        )
    pct = round(prob * 100)

    if ml_assessment.prediction == "phishing_like":
        if prob < 0.75:
            return MLExplanation(
                status="available",
                signal_band="phishing_like_borderline",
                summary=(
                    f"The advisory machine-learning model gave a borderline phishing-like score "
                    f"({pct}%, just above its {round(threshold * 100)}% decision cutoff)."
                ),
                interpretation=(
                    "Borderline scores can occur on legitimate websites with complex paths or "
                    "subdomains (the model had a ~5.4% false-positive rate in evaluation). "
                    "Treat this as a mild prompt to double-check the domain, not proof of phishing."
                ),
                score_contribution=ml_score_contribution,
            )
        return MLExplanation(
            status="available",
            signal_band="phishing_like_strong" if prob >= 0.90 else "phishing_like_elevated",
            summary=(
                f"The advisory machine-learning model found URL structure patterns resembling "
                f"phishing links in its training data (score: {pct}%)."
            ),
            interpretation=(
                "This is an advisory pattern signal, not confirmation that the site is malicious. "
                "Use it alongside the concrete static findings above."
            ),
            score_contribution=ml_score_contribution,
        )

    # benign_like
    if prob >= max(0.0, threshold - 0.10):
        return MLExplanation(
            status="available",
            signal_band="benign_like_borderline",
            summary=(
                f"The advisory machine-learning model classified the URL structure as benign-like, "
                f"though near its decision boundary ({pct}% vs {round(threshold * 100)}% cutoff)."
            ),
            interpretation=(
                "A borderline benign-like score does not confirm a website is safe and never "
                "overrides deterministic warnings."
            ),
            score_contribution=0,
        )

    return MLExplanation(
        status="available",
        signal_band="benign_like_clear",
        summary=(
            f"The advisory machine-learning model did not find strong phishing-like lexical "
            f"patterns (score: {pct}%)."
        ),
        interpretation=(
            "This does not prove the website is safe: in held-out evaluation the lexical model "
            "missed roughly 30% of phishing URLs (for example, links hosted on clean shorteners "
            "or trusted cloud services)."
        ),
        score_contribution=0,
    )


def explain_reputation(lookup: "ReputationLookupResult") -> ReputationStatus:
    """Translate an external threat-intelligence lookup into clear, honest guidance."""
    status = lookup.status
    stats_model: Optional[ReputationStats] = None
    if lookup.stats is not None:
        stats_model = ReputationStats(
            malicious=lookup.stats.malicious,
            suspicious=lookup.stats.suspicious,
            harmless=lookup.stats.harmless,
            undetected=lookup.stats.undetected,
            timeout=lookup.stats.timeout,
            total_engines=lookup.stats.total_engines,
        )

    date_note = (
        f" Last analyzed on {lookup.last_analysis_utc[:10]} (UTC)."
        if lookup.last_analysis_utc
        else ""
    )

    if status == "not_requested":
        summary = "External reputation lookup was not requested for this check."
        interpretation = (
            "External checking is opt-in so potentially sensitive URLs are not shared with "
            "third parties by default. Static rules and offline ML still ran locally."
        )
    elif status == "not_configured":
        summary = "External reputation lookup is not configured on the backend."
        interpretation = (
            "No VirusTotal API key is set, so external threat intelligence could not be queried. "
            "Local static and ML analyses were completed normally."
        )
    elif status == "skipped_sensitive_url":
        summary = (
            lookup.detail
            if lookup.detail
            else "External reputation lookup was skipped because the URL contains embedded credentials."
        )
        interpretation = (
            "To avoid sharing potentially sensitive URL information with a third party, this URL "
            "was not sent to VirusTotal. Local URL analysis and machine-learning assessment were "
            "still performed."
        )
    elif status == "found" and stats_model is not None:
        total = stats_model.total_engines
        mal = stats_model.malicious
        susp = stats_model.suspicious
        if mal > 0:
            summary = (
                f"VirusTotal reports that {mal} of {total} security engine(s) flagged this URL "
                f"as malicious (and {susp} as suspicious).{date_note}"
            )
            interpretation = (
                "This is a serious third-party warning signal, though individual security engines "
                "vary in sensitivity and false positives can occasionally occur."
            )
        elif susp > 0:
            summary = (
                f"VirusTotal reports that {susp} of {total} security engine(s) marked this URL "
                f"as suspicious, with 0 malicious detections.{date_note}"
            )
            interpretation = (
                "Suspicious verdicts warrant extra caution, but they do not independently confirm "
                "that the site is phishing."
            )
        else:
            summary = (
                f"VirusTotal found an existing report with 0 malicious and 0 suspicious "
                f"detections across {total} engine(s).{date_note}"
            )
            interpretation = (
                "Zero third-party detections does not guarantee that a URL is safe, especially "
                "for newly created or targeted phishing links. It never overrides local warnings."
            )
    elif status == "not_found":
        summary = "No existing VirusTotal reputation record was found for this URL."
        interpretation = (
            "Not found does not mean the URL is safe—brand-new or private URLs often have no "
            "existing report, and this tool never submits user URLs for new scanning."
        )
    elif status == "rate_limited":
        summary = "VirusTotal API rate limit was reached, so external reputation could not be checked."
        interpretation = (
            "Rate limiting is not a clean result. Rely on local static warnings and try again later."
        )
    elif status == "timeout":
        summary = "The VirusTotal lookup timed out before a report could be retrieved."
        interpretation = (
            "External reputation could not be obtained. Do not treat a timeout as a clean result."
        )
    elif status == "unavailable":
        summary = "The VirusTotal reputation service could not be reached or denied access."
        interpretation = (
            "No external reputation information is available; this is distinct from a zero-detection report."
        )
    else:
        summary = "An unexpected error occurred while reading external reputation data."
        interpretation = (
            "External reputation could not be verified. Local static and ML analyses remain available."
        )

    return ReputationStatus(
        status=status,
        provider=lookup.provider,
        checked=lookup.checked,
        cached=lookup.cached,
        stats=stats_model,
        last_analysis_date=lookup.last_analysis_date,
        last_analysis_utc=lookup.last_analysis_utc,
        summary=summary,
        interpretation=interpretation,
        message=summary,
    )


def build_recommendations(
    findings: list[Finding],
    risk_assessment: RiskAssessment,
    ml_assessment: Optional[MLAssessment] = None,
    reputation: Optional[ReputationStatus] = None,
) -> list[str]:
    """Generate practical, non-contradictory safe-browsing recommendations from actual findings."""
    recs: list[str] = []
    rule_ids = {f.rule_id for f in findings}

    def _add(text: str) -> None:
        if text not in recs:
            recs.append(text)

    if "POTENTIAL_BRAND_IMPERSONATION" in rule_ids or "HOSTNAME_SECURITY_LURE" in rule_ids:
        _add(
            "Navigate to the organization's official website independently using a saved bookmark "
            "or trusted search rather than signing in through this link."
        )

    if "AUTHORITY_USERINFO" in rule_ids:
        _add(
            "Avoid following links containing '@' before the domain name, as they can disguise "
            "the actual server you connect to."
        )

    if "IP_HOSTNAME" in rule_ids:
        _add(
            "Do not enter passwords, one-time codes, or financial details on raw IP-address URLs "
            "unless you have independently confirmed the local device or operator."
        )

    if "PUNYCODE_HOMOGRAPH_RISK" in rule_ids or "PUNYCODE_IDN" in rule_ids:
        _add(
            "Inspect the exact domain spelling carefully and use a trusted bookmark for sensitive "
            "accounts to avoid lookalike character tricks."
        )

    if "URL_SHORTENER" in rule_ids:
        _add(
            "Be cautious with shortened URLs from unexpected messages because they conceal the "
            "final destination website."
        )

    if "INSECURE_HTTP_SCHEME" in rule_ids:
        _add(
            "Never submit passwords, OTPs, or payment information over an unencrypted HTTP connection."
        )

    if "SUSPICIOUS_PATH_OR_QUERY" in rule_ids:
        _add(
            "Verify both the main registered domain and any redirect destination parameter before "
            "entering account credentials."
        )

    if "EXCESSIVE_SUBDOMAINS" in rule_ids or "UNUSUAL_TLD" in rule_ids or "EXTREMELY_LONG_URL" in rule_ids or "UNUSUALLY_LONG_URL" in rule_ids:
        _add(
            "Focus on the registered domain immediately before the public suffix (such as '.com' "
            "or '.co.uk') to identify who actually controls the address."
        )

    if (
        not findings
        and ml_assessment is not None
        and ml_assessment.status == "available"
        and ml_assessment.prediction == "phishing_like"
    ):
        _add(
            "Because the advisory lexical model noticed phishing-like URL structure, confirm the "
            "link's source and domain independently before entering sensitive information."
        )

    if (
        reputation is not None
        and reputation.status == "found"
        and reputation.stats is not None
        and (reputation.stats.malicious > 0 or reputation.stats.suspicious > 0)
    ):
        _add(
            "External security engines flagged this URL in VirusTotal; avoid opening it or "
            "entering credentials unless you can independently verify it through an official channel."
        )

    if risk_assessment.risk_level in ("High", "Very High"):
        _add(
            "If this link arrived in an unexpected email or text message, verify the request through "
            "an official phone number or app rather than replying or submitting data."
        )

    _add(
        "Verify the registered domain before entering sensitive information, and remember that "
        "static URL checks cannot guarantee a site is safe."
    )

    return recs[:6]
