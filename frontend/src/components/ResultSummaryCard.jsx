import {
  AlertTriangle,
  ArrowUpRight,
  Clock,
  Cpu,
  Database,
  Globe,
  Info,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
} from 'lucide-react';
import {
  formatCacheLabel,
  formatMlShortLabel,
  formatReputationShortLabel,
  formatRiskPredictionLabel,
  getOverallVerdictHeading,
} from '../utils/statusLabels';
import { getRiskTokenKey } from '../utils/urlValidation';

function RiskIcon({ riskLevel }) {
  switch (riskLevel) {
    case 'Low':
      return <ShieldCheck size={16} aria-hidden="true" />;
    case 'Moderate':
      return <AlertTriangle size={16} aria-hidden="true" />;
    case 'High':
      return <ShieldAlert size={16} aria-hidden="true" />;
    case 'Very High':
      return <ShieldX size={16} aria-hidden="true" />;
    default:
      return <Info size={16} aria-hidden="true" />;
  }
}

export default function ResultSummaryCard({ analysis, onOpenDetails }) {
  if (!analysis) {
    return null;
  }

  const risk = analysis.risk_assessment;
  const tone = getRiskTokenKey(risk.risk_level);
  const pct = Math.max(0, Math.min(100, Math.round((risk.score / risk.max_score) * 100)));
  const cacheStatus = analysis.cache?.status || 'miss';
  const verdict = getOverallVerdictHeading(risk);
  const vtMaliciousCount =
    analysis.reputation?.status === 'found' ? (analysis.reputation.stats?.malicious ?? 0) : 0;

  return (
    <section
      className={`panel-card summary-card risk-card--${tone}`}
      aria-labelledby="summary-card-heading"
    >
      <div className="panel-header-row">
        <div className="summary-title-col">
          <div className="summary-badges-row">
            <span className={`risk-badge risk-badge--${tone}`}>
              <RiskIcon riskLevel={risk.risk_level} />
              <span>{formatRiskPredictionLabel(risk)}</span>
            </span>
            <span
              className={`cache-pill ${cacheStatus === 'hit' ? 'cache-pill--hit' : 'cache-pill--miss'}`}
            >
              {cacheStatus === 'hit' ? (
                <Clock size={12} aria-hidden="true" />
              ) : (
                <Database size={12} aria-hidden="true" />
              )}
              <span>{formatCacheLabel(cacheStatus)}</span>
            </span>
          </div>
          <h2 id="summary-card-heading" className="summary-verdict">
            {verdict}
          </h2>
          <p className="summary-url mono-wrap">{analysis.parsed_url.normalized_url}</p>
        </div>

        <div className="summary-score-chip">
          <span className="summary-score-num">{risk.score}</span>
          <span className="summary-score-max">/ {risk.max_score}</span>
        </div>
      </div>

      <div
        className="score-meter-track summary-meter"
        role="progressbar"
        aria-label="Heuristic risk warning score"
        aria-valuemin={0}
        aria-valuemax={risk.max_score}
        aria-valuenow={risk.score}
      >
        <div className={`score-meter-fill score-meter-fill--${tone}`} style={{ width: `${pct}%` }} />
      </div>

      <p className="risk-summary">{risk.summary}</p>
      {vtMaliciousCount > 0 && (
        <p className="risk-summary">
          <strong>External Threat Intelligence Alert:</strong> VirusTotal reported{' '}
          {vtMaliciousCount} security vendor(s) flagging this URL as malicious. Treat with high
          caution regardless of local static score.
        </p>
      )}

      <div className="summary-meta-grid">
        <div className="metric-box">
          <span className="metric-label">Risk Category</span>
          <span className="metric-value">{risk.category_label}</span>
        </div>
        <div className="metric-box">
          <span className="metric-label">Detected Findings</span>
          <span className="metric-value">{analysis.total_findings}</span>
        </div>
        <div className="metric-box">
          <span className="metric-label">ML Assessment</span>
          <span className="metric-value">
            <Cpu size={13} aria-hidden="true" />{' '}
            {formatMlShortLabel(analysis.ml_assessment.status, analysis.ml_assessment.prediction)}
          </span>
        </div>
        <div className="metric-box">
          <span className="metric-label">External Reputation</span>
          <span className="metric-value">
            <Globe size={13} aria-hidden="true" />{' '}
            {formatReputationShortLabel(analysis.reputation)}
          </span>
        </div>
      </div>

      <div className="summary-actions-row">
        <button type="button" className="btn btn-primary" onClick={onOpenDetails}>
          <span>Open Detailed Report</span>
          <ArrowUpRight size={16} aria-hidden="true" />
        </button>
        <span className="muted-note">
          Warning-sign heuristic assessment only — does not guarantee website safety.
        </span>
      </div>
    </section>
  );
}
