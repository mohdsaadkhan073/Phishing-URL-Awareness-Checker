import { AlertTriangle, Cpu, Info, ShieldCheck, ShieldOff } from 'lucide-react';

function getMlStateMeta(mlAssessment, mlExplanation) {
  if (!mlAssessment || mlAssessment.status !== 'available') {
    return {
      label: 'Model Unavailable',
      tone: 'neutral',
      Icon: ShieldOff,
    };
  }

  const band = mlExplanation?.signal_band || '';
  if (band.includes('borderline')) {
    return {
      label:
        mlAssessment.prediction === 'phishing_like'
          ? 'Borderline Phishing-Like'
          : 'Borderline Benign-Like',
      tone: 'moderate',
      Icon: Info,
    };
  }

  if (mlAssessment.prediction === 'phishing_like') {
    return {
      label: 'Phishing-Like Lexical Pattern',
      tone: 'high',
      Icon: AlertTriangle,
    };
  }

  return {
    label: 'Benign-Like Lexical Pattern',
    tone: 'low',
    Icon: ShieldCheck,
  };
}

export default function MlAssessmentCard({ mlAssessment, mlExplanation }) {
  if (!mlAssessment) {
    return null;
  }

  const { label, tone, Icon } = getMlStateMeta(mlAssessment, mlExplanation);
  const isAvailable = mlAssessment.status === 'available';
  const likelihoodPct =
    typeof mlAssessment.phishing_likelihood === 'number'
      ? `${Math.round(mlAssessment.phishing_likelihood * 100)}%`
      : 'N/A';
  const thresholdPct =
    typeof mlAssessment.threshold === 'number'
      ? `${Math.round(mlAssessment.threshold * 100)}%`
      : 'N/A';

  return (
    <section className="panel-card" aria-labelledby="ml-heading">
      <div className="panel-header-row">
        <div>
          <span className="section-eyebrow">ADVISORY OFFLINE LEXICAL MODEL</span>
          <h2 id="ml-heading" className="panel-title">
            Machine-Learning Assessment
          </h2>
        </div>
        <span className={`severity-badge severity-badge--${tone}`}>
          <Icon size={14} aria-hidden="true" />
          <span>{label}</span>
        </span>
      </div>

      {mlExplanation ? (
        <div className="signal-copy">
          <p className="signal-summary">{mlExplanation.summary}</p>
          <p className="signal-interpretation">{mlExplanation.interpretation}</p>
        </div>
      ) : (
        <p className="signal-summary">{mlAssessment.message}</p>
      )}

      {isAvailable ? (
        <div className="mini-metrics-row">
          <div className="mini-metric">
            <span className="mini-metric-label">Model lexical score</span>
            <span className="mini-metric-val mono-inline">{likelihoodPct}</span>
          </div>
          <div className="mini-metric">
            <span className="mini-metric-label">Operating cutoff</span>
            <span className="mini-metric-val mono-inline">{thresholdPct}</span>
          </div>
          <div className="mini-metric">
            <span className="mini-metric-label">Score contribution</span>
            <span className="mini-metric-val mono-inline">
              +{mlExplanation.score_contribution} pts
            </span>
          </div>
          <div className="mini-metric">
            <span className="mini-metric-label">Classifier</span>
            <span className="mini-metric-val mono-inline">
              <Cpu size={12} aria-hidden="true" />{' '}
              {mlAssessment.model_name}
              {mlAssessment.feature_schema_version
                ? ` (schema ${mlAssessment.feature_schema_version})`
                : ''}
            </span>
          </div>
        </div>
      ) : (
        <p className="muted-note">
          Deterministic URL inspection and risk scoring ran without the ML signal. Unavailable
          model status is neither a safe verdict nor a threat detection.
        </p>
      )}
    </section>
  );
}
