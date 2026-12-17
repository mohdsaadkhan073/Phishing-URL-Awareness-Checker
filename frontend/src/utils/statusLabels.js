/** Shared formatting helpers for ThreatScan summary cards, modal overview, and history rows. */

export function formatMlShortLabel(mlStatus, mlPrediction) {
  if (mlStatus !== 'available') {
    return 'Model Unavailable';
  }
  return mlPrediction === 'phishing_like' ? 'Phishing-Like' : 'Benign-Like';
}

export function formatReputationShortLabel(status) {
  switch (status) {
    case 'found':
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

export function formatRiskPredictionLabel(riskLevel) {
  switch (riskLevel) {
    case 'Low':
      return 'Prediction: Safe';
    case 'Moderate':
      return 'Prediction: Caution';
    case 'High':
      return 'Prediction: Suspicious';
    case 'Very High':
      return 'Prediction: High Risk';
    default:
      return 'Prediction: Unknown';
  }
}

export function getOverallVerdictHeading(riskLevel) {
  switch (riskLevel) {
    case 'Low':
      return 'No significant warning signs detected.';
    case 'Moderate':
      return 'Moderate warning signs detected.';
    case 'High':
      return 'Potentially risky URL.';
    case 'Very High':
      return 'High-risk URL warning signs detected.';
    default:
      return 'URL analysis completed.';
  }
}
