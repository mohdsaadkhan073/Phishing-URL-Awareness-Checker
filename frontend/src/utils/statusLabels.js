/** Shared formatting helpers for ThreatScan summary cards, modal overview, and history rows. */

export function formatMlShortLabel(mlStatus, mlPrediction) {
  if (mlStatus !== 'available') {
    return 'Model Unavailable';
  }
  return mlPrediction === 'phishing_like' ? 'Phishing-Like' : 'Benign-Like';
}

export function formatReputationShortLabel(statusOrRep) {
  const status =
    typeof statusOrRep === 'object' && statusOrRep !== null ? statusOrRep.status : statusOrRep;
  const stats = typeof statusOrRep === 'object' && statusOrRep !== null ? statusOrRep.stats : null;

  switch (status) {
    case 'found':
      if ((stats?.malicious ?? 0) > 0) {
        return `Flagged Malicious (${stats.malicious})`;
      }
      if ((stats?.suspicious ?? 0) > 0) {
        return `Flagged Suspicious (${stats.suspicious})`;
      }
      if (stats) {
        return '0 Vendor Flags (Unverified)';
      }
      return 'Report Found';
    case 'not_found':
      return 'No Report Found';
    case 'not_requested':
      return 'Not Requested (Opt-in Off)';
    case 'not_configured':
      return 'Not Configured';
    case 'skipped_sensitive_url':
      return 'Skipped (Sensitive URL)';
    case 'rate_limited':
      return 'Rate Limited';
    case 'timeout':
      return 'Timed Out';
    case 'unavailable':
      return 'Unavailable';
    case 'error':
      return 'Lookup Error';
    default:
      return 'Not Checked';
  }
}

export function formatCacheLabel(cacheStatus) {
  return cacheStatus === 'hit' ? 'Retrieved from Cache' : 'Newly Analyzed';
}

export function formatUtcTimestamp(isoString) {
  if (!isoString || typeof isoString !== 'string') {
    return '';
  }
  return `${isoString.replace('T', ' ').slice(0, 19)} UTC`;
}

export function formatRiskPredictionLabel(riskAssessmentOrLevel) {
  if (
    typeof riskAssessmentOrLevel === 'object' &&
    riskAssessmentOrLevel !== null &&
    typeof riskAssessmentOrLevel.verdict_label === 'string' &&
    riskAssessmentOrLevel.verdict_label.trim()
  ) {
    return riskAssessmentOrLevel.verdict_label;
  }

  const riskLevel =
    typeof riskAssessmentOrLevel === 'object' && riskAssessmentOrLevel !== null
      ? riskAssessmentOrLevel.risk_level
      : riskAssessmentOrLevel;

  switch (riskLevel) {
    case 'Low':
      return 'Low Risk Signals — Unverified';
    case 'Moderate':
      return 'Moderate Risk';
    case 'High':
      return 'High Risk';
    case 'Very High':
      return 'Very High Risk';
    default:
      return 'Assessment Unverified';
  }
}

export function getOverallVerdictHeading(riskAssessmentOrLevel) {
  if (
    typeof riskAssessmentOrLevel === 'object' &&
    riskAssessmentOrLevel !== null &&
    typeof riskAssessmentOrLevel.headline === 'string' &&
    riskAssessmentOrLevel.headline.trim()
  ) {
    return riskAssessmentOrLevel.headline;
  }

  const riskLevel =
    typeof riskAssessmentOrLevel === 'object' && riskAssessmentOrLevel !== null
      ? riskAssessmentOrLevel.risk_level
      : riskAssessmentOrLevel;

  switch (riskLevel) {
    case 'Low':
      return 'No static warning indicators detected — legitimacy unverified.';
    case 'Moderate':
      return 'Moderate-risk warning indicators detected — verify before trusting.';
    case 'High':
      return 'High-risk warning indicators detected — avoid sharing sensitive data.';
    case 'Very High':
      return 'Very high-risk warning indicators detected — do not enter credentials.';
    default:
      return 'URL analysis completed — legitimacy unverified.';
  }
}
