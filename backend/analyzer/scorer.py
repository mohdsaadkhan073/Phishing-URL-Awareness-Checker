"""Transparent, correlation-aware heuristic risk scoring engine.

Combines:
1. Deterministic rule findings grouped by evidence domain so correlated warnings
   about the same URL characteristic cannot exaggerate the score.
2. Optional advisory ML lexical assessment (`MLAssessment`), bounded to 0..15
   points when phishing-like and 0 points when benign-like or unavailable.

A benign-like ML prediction never erases deterministic findings, and a low score
never guarantees website safety.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import math
from typing import Literal, Optional

from .models import (
    Finding,
    MLAssessment,
    RiskAssessment,
    ScoringBasis,
    ScoringGroupContribution,
)

MAX_RISK_SCORE = 100

# Configurable per-rule base weights aligned with masterplan/roadmap heuristics.
DEFAULT_RULE_WEIGHTS: dict[str, dict[str, int]] = {
    "POTENTIAL_BRAND_IMPERSONATION": {"high": 25, "medium": 18, "low": 10, "info": 2},
    "HOSTNAME_SECURITY_LURE": {"high": 20, "medium": 15, "low": 8, "info": 2},
    "PUNYCODE_HOMOGRAPH_RISK": {"high": 25, "medium": 18, "low": 10, "info": 2},
    "PUNYCODE_IDN": {"high": 12, "medium": 8, "low": 6, "info": 2},
    "EXCESSIVE_SUBDOMAINS": {"high": 15, "medium": 10, "low": 7, "info": 2},
    "UNUSUAL_TLD": {"high": 10, "medium": 7, "low": 5, "info": 1},
    "IP_HOSTNAME": {"high": 25, "medium": 15, "low": 10, "info": 2},
    "AUTHORITY_USERINFO": {"high": 20, "medium": 15, "low": 10, "info": 2},
    "URL_SHORTENER": {"high": 18, "medium": 15, "low": 8, "info": 2},
    "EXTREMELY_LONG_URL": {"high": 14, "medium": 10, "low": 6, "info": 2},
    "UNUSUALLY_LONG_URL": {"high": 8, "medium": 6, "low": 5, "info": 1},
    "SUSPICIOUS_PATH_OR_QUERY": {"high": 18, "medium": 12, "low": 5, "info": 1},
    "TRAILING_DOT_HOSTNAME": {"high": 20, "medium": 15, "low": 5, "info": 1},
    "SINGLE_LABEL_HOSTNAME": {"high": 18, "medium": 12, "low": 5, "info": 1},
    "SUSPICIOUS_FRAGMENT_PATTERN": {"high": 18, "medium": 12, "low": 5, "info": 1},
    "INSECURE_HTTP_SCHEME": {"high": 10, "medium": 7, "low": 5, "info": 1},
}

DEFAULT_FALLBACK_SEVERITY_WEIGHTS: dict[str, int] = {
    "high": 15,
    "medium": 10,
    "low": 5,
    "info": 1,
}

# Correlation groups prevent multiple related warnings on the same URL component
# from inflating the heuristic warning score beyond a defensible group ceiling.
RULE_TO_GROUP: dict[str, str] = {
    "POTENTIAL_BRAND_IMPERSONATION": "hostname_deception",
    "HOSTNAME_SECURITY_LURE": "hostname_deception",
    "PUNYCODE_HOMOGRAPH_RISK": "hostname_deception",
    "PUNYCODE_IDN": "hostname_deception",
    "EXCESSIVE_SUBDOMAINS": "hostname_deception",
    "UNUSUAL_TLD": "hostname_deception",
    "TRAILING_DOT_HOSTNAME": "hostname_deception",
    "SINGLE_LABEL_HOSTNAME": "hostname_deception",
    "IP_HOSTNAME": "host_identity_authority",
    "AUTHORITY_USERINFO": "host_identity_authority",
    "URL_SHORTENER": "host_identity_authority",
    "EXTREMELY_LONG_URL": "url_length_and_path",
    "UNUSUALLY_LONG_URL": "url_length_and_path",
    "SUSPICIOUS_PATH_OR_QUERY": "url_length_and_path",
    "SUSPICIOUS_FRAGMENT_PATTERN": "url_length_and_path",
    "INSECURE_HTTP_SCHEME": "transport_security",
}

DEFAULT_GROUP_CAPS: dict[str, int] = {
    "hostname_deception": 30,
    "host_identity_authority": 35,
    "url_length_and_path": 20,
    "transport_security": 5,
    "other": 10,
}

GROUP_LABELS: dict[str, str] = {
    "hostname_deception": "Domain & Hostname Deception Signals",
    "host_identity_authority": "Host Identity, Authority & Destination Opacity",
    "url_length_and_path": "URL Length, Path & Query Structure",
    "transport_security": "Transport Security",
    "other": "Additional Static Signals",
}


@dataclass(frozen=True)
class ScoringConfig:
    """Configurable weights, correlation group caps, and ML advisory caps."""

    rule_weights: dict[str, dict[str, int]] = field(
        default_factory=lambda: DEFAULT_RULE_WEIGHTS
    )
    fallback_severity_weights: dict[str, int] = field(
        default_factory=lambda: DEFAULT_FALLBACK_SEVERITY_WEIGHTS
    )
    group_caps: dict[str, int] = field(default_factory=lambda: DEFAULT_GROUP_CAPS)
    ml_borderline_margin: float = 0.10
    ml_borderline_points: int = 6
    ml_elevated_points: int = 11
    ml_strong_points: int = 15


def _raw_rule_weight(finding: Finding, config: ScoringConfig) -> int:
    rule_table = config.rule_weights.get(finding.rule_id)
    if rule_table and finding.severity in rule_table:
        return rule_table[finding.severity]
    return config.fallback_severity_weights.get(finding.severity, 5)


def classify_risk_score(
    score: int,
) -> tuple[Literal["Low", "Moderate", "High", "Very High"], str]:
    """Map bounded 0-100 heuristic score to approved roadmap thresholds and labels."""
    if score >= 75:
        return "Very High", "Very high risk"
    if score >= 50:
        return "High", "High risk"
    if score >= 25:
        return "Moderate", "Moderate risk"
    return "Low", "Low apparent risk"


def _evaluate_ml_contribution(
    ml_assessment: Optional[MLAssessment], config: ScoringConfig
) -> tuple[int, Literal["available", "unavailable", "not_provided"], str]:
    """Return (ml_points, status, ml_band_description)."""
    if ml_assessment is None:
        return 0, "not_provided", "not_provided"
    if ml_assessment.status != "available" or ml_assessment.phishing_likelihood is None:
        return 0, "unavailable", "unavailable"

    prob = ml_assessment.phishing_likelihood
    threshold = ml_assessment.threshold if ml_assessment.threshold is not None else 0.56
    if not math.isfinite(prob) or prob < 0.0 or prob > 1.0 or not math.isfinite(threshold):
        return 0, "unavailable", "unavailable"

    if prob < max(0.0, threshold - config.ml_borderline_margin):
        return 0, "available", "benign_like_clear"
    if prob < threshold:
        return 0, "available", "benign_like_borderline"
    if prob < 0.75:
        return config.ml_borderline_points, "available", "phishing_like_borderline"
    if prob < 0.90:
        return config.ml_elevated_points, "available", "phishing_like_elevated"
    return config.ml_strong_points, "available", "phishing_like_strong"


def _build_authoritative_verdict(
    risk_level: str,
    findings: list[Finding],
    ml_band: str,
) -> tuple[str, str]:
    """Return consistent backend `(verdict_label, headline)` without ever claiming safety."""
    if risk_level == "Very High":
        return (
            "Very High Risk",
            "Very high-risk warning indicators detected — do not enter credentials.",
        )
    if risk_level == "High":
        return (
            "High Risk",
            "High-risk warning indicators detected — avoid sharing sensitive data.",
        )
    if risk_level == "Moderate":
        return (
            "Moderate Risk",
            "Moderate-risk warning indicators detected — verify before trusting.",
        )

    is_ml_flagged = ml_band in (
        "phishing_like_borderline",
        "phishing_like_elevated",
        "phishing_like_strong",
    )
    if not findings and not is_ml_flagged:
        return (
            "Low Risk Signals — Unverified",
            "No static warning indicators detected — legitimacy unverified.",
        )
    return (
        "Low Risk Signals — Unverified",
        "Low static warning indicators detected — verify before trusting.",
    )


def _build_overall_summary(
    risk_level: str,
    findings: list[Finding],
    ml_assessment: Optional[MLAssessment],
    ml_band: str,
) -> str:
    if not findings:
        if ml_band in ("phishing_like_borderline", "phishing_like_elevated", "phishing_like_strong"):
            return (
                "No deterministic structural warnings were triggered, though the advisory "
                "lexical ML model noticed patterns resembling phishing URLs in its training data. "
                "Legitimacy is not verified — inspect the domain independently before trusting the link."
            )
        if ml_assessment is None or ml_assessment.status != "available":
            return (
                "No common static URL warning signs were detected (note: the advisory ML model "
                "was unavailable and external threat intelligence was not checked). Legitimacy is "
                "not verified — absence of warnings does not guarantee website safety."
            )
        return (
            "No common static URL warning signs were detected and the advisory lexical ML model "
            "did not flag phishing-like patterns. Legitimacy is not verified — static inspection "
            "cannot inspect live page content, domain age, or non-phishing infrastructure threats."
        )

    high_count = sum(1 for f in findings if f.severity == "high")
    med_count = sum(1 for f in findings if f.severity == "medium")

    if risk_level == "Very High":
        return (
            f"Very high-risk warning indicators ({len(findings)} static finding(s), "
            f"including {high_count} high-severity warning(s)) were detected. Treat this URL "
            "with extreme caution and do not enter credentials or sensitive data."
        )
    if risk_level == "High":
        return (
            f"High-risk warning indicators ({len(findings)} static finding(s)) suggest this "
            "URL poses significant deception or credential-phishing signals. Avoid submitting "
            "credentials or sensitive information."
        )
    if risk_level == "Moderate":
        return (
            f"Moderate-risk warning indicators ({len(findings)} static finding(s), including "
            f"{high_count + med_count} medium/high indicator(s)) were identified. Review each "
            "explanation and verify the true registered domain before proceeding."
        )
    return (
        f"Low apparent warning indicators ({len(findings)} contextual finding(s)) were "
        "detected. Legitimacy is not verified — confirm the registered domain normally before "
        "submitting sensitive details."
    )


def compute_risk_assessment(
    findings: list[Finding],
    ml_assessment: Optional[MLAssessment] = None,
    config: ScoringConfig | None = None,
) -> tuple[RiskAssessment, dict[str, int]]:
    """Compute a bounded, non-redundant RiskAssessment and per-rule applied points.

    Returns:
        (RiskAssessment, per_rule_applied_points) where `sum(per_rule_applied_points.values())`
        equals `risk_assessment.deterministic_score` for transparent attribution.
    """
    active_config = config if config is not None else ScoringConfig()

    grouped_findings: dict[str, list[tuple[Finding, int]]] = {}
    for finding in findings:
        group_key = RULE_TO_GROUP.get(finding.rule_id, "other")
        raw_pts = _raw_rule_weight(finding, active_config)
        grouped_findings.setdefault(group_key, []).append((finding, raw_pts))

    group_contributions: list[ScoringGroupContribution] = []
    per_rule_points: dict[str, int] = {}
    deterministic_score = 0

    for group_key, items in grouped_findings.items():
        cap = active_config.group_caps.get(group_key, 15)
        raw_sum = sum(pts for _, pts in items)
        applied_sum = min(raw_sum, cap)
        deterministic_score += applied_sum

        # Attribute applied points deterministically in descending raw-weight order
        # so per-finding contributions sum exactly to `applied_sum`.
        remaining = applied_sum
        for finding, raw_pts in sorted(items, key=lambda pair: pair[1], reverse=True):
            allocated = min(raw_pts, remaining)
            per_rule_points[finding.rule_id] = (
                per_rule_points.get(finding.rule_id, 0) + allocated
            )
            remaining -= allocated

        group_contributions.append(
            ScoringGroupContribution(
                group_id=group_key,
                group_label=GROUP_LABELS.get(group_key, group_key),
                raw_points=raw_sum,
                applied_points=applied_sum,
                cap=cap,
                rule_ids=[f.rule_id for f, _ in items],
            )
        )

    ml_points, ml_status, ml_band = _evaluate_ml_contribution(ml_assessment, active_config)
    # Enforce global 100-point ceiling on deterministic_score as well (for custom configs)
    # and cap applied ML points so deterministic_score + ml_score_contribution == score.
    if deterministic_score > MAX_RISK_SCORE:
        scale_excess = deterministic_score - MAX_RISK_SCORE
        deterministic_score = MAX_RISK_SCORE
        # Trim excess from the last attributed rule(s) to preserve exact sum consistency
        for rule_key in list(per_rule_points.keys())[::-1]:
            if scale_excess <= 0:
                break
            deduct = min(per_rule_points[rule_key], scale_excess)
            per_rule_points[rule_key] -= deduct
            scale_excess -= deduct

    total_score = min(MAX_RISK_SCORE, deterministic_score + ml_points)
    applied_ml_points = total_score - deterministic_score
    risk_level, category_label = classify_risk_score(total_score)

    basis = ScoringBasis(
        groups=group_contributions,
        ml_band=ml_band,
        explanation=(
            "Deterministic findings are grouped by URL characteristic and capped per group to "
            "avoid double-counting related warnings. When available, an advisory ML lexical signal "
            "can add up to 15 points when phishing-like, and adds 0 points when benign-like or "
            "unavailable so it never erases rule-based warnings."
        ),
    )

    uncertainty_note = (
        "This heuristic warning score is not a probability of phishing or a guarantee of safety. "
        "Static analysis does not inspect live webpage content or domain age (any external "
        "reputation check is reported separately), and the offline ML classifier has an observed "
        "~5.4% false-positive rate and ~30.2% false-negative rate on unseen evaluation domains."
    )

    verdict_label, headline = _build_authoritative_verdict(risk_level, findings, ml_band)
    summary = _build_overall_summary(risk_level, findings, ml_assessment, ml_band)

    assessment = RiskAssessment(
        score=total_score,
        max_score=MAX_RISK_SCORE,
        risk_level=risk_level,
        category_label=category_label,
        verdict_label=verdict_label,
        headline=headline,
        summary=summary,
        deterministic_score=deterministic_score,
        ml_score_contribution=applied_ml_points,
        ml_signal_status=ml_status,
        scoring_basis=basis,
        uncertainty_note=uncertainty_note,
    )
    return assessment, per_rule_points
