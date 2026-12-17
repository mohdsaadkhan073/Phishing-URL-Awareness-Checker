import { useState } from 'react';
import {
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  Info,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
} from 'lucide-react';
import { formatRiskPredictionLabel } from '../utils/statusLabels';
import { getRiskTokenKey } from '../utils/urlValidation';
import TooltipHint from './TooltipHint';

function RiskLevelIcon({ riskLevel }) {
  switch (riskLevel) {
    case 'Low':
      return <ShieldCheck size={15} aria-hidden="true" />;
    case 'Moderate':
      return <AlertTriangle size={15} aria-hidden="true" />;
    case 'High':
      return <ShieldAlert size={15} aria-hidden="true" />;
    case 'Very High':
      return <ShieldX size={15} aria-hidden="true" />;
    default:
      return <Info size={15} aria-hidden="true" />;
  }
}

export default function RiskAssessmentCard({
  riskAssessment,
  defaultShowBasis = false,
  mode = 'full',
}) {
  const [showBasis, setShowBasis] = useState(defaultShowBasis);

  if (!riskAssessment) {
    return null;
  }

  const tone = getRiskTokenKey(riskAssessment.risk_level);
  const maxScore = riskAssessment.max_score;
  const pct = Math.max(0, Math.min(100, Math.round((riskAssessment.score / maxScore) * 100)));
  const groups = riskAssessment.scoring_basis.groups;

  if (mode === 'breakdown') {
    return (
      <section className="panel-card" aria-labelledby="score-breakdown-heading">
        <div className="panel-header-row">
          <div>
            <span className="section-eyebrow">TRANSPARENT SCORE ATTRIBUTION</span>
            <h3 id="score-breakdown-heading" className="panel-title">
              Risk Score Breakdown ({riskAssessment.score} / {maxScore})
            </h3>
          </div>
          <div className="overview-badge-group">
            <span className={`risk-badge risk-badge--${tone}`}>
              <RiskLevelIcon riskLevel={riskAssessment.risk_level} />
              <span>{formatRiskPredictionLabel(riskAssessment.risk_level)}</span>
            </span>
            <TooltipHint
              text={riskAssessment.scoring_basis?.explanation}
              label="How heuristic and ML points are combined"
              position="bottom"
            />
          </div>
        </div>

        <div className="score-breakdown-grid">
          <div className="metric-box">
            <span className="metric-label">Deterministic rules</span>
            <span className="metric-value">{riskAssessment.deterministic_score} pts</span>
          </div>
          <div className="metric-box">
            <span className="metric-label">Advisory ML signal</span>
            <span className="metric-value">
              {riskAssessment.ml_signal_status === 'available'
                ? `+${riskAssessment.ml_score_contribution} pts`
                : 'Unavailable (not applied)'}
            </span>
          </div>
          <div className="metric-box">
            <span className="metric-label">External reputation</span>
            <span className="metric-value">Reported separately</span>
          </div>
        </div>

        {riskAssessment.scoring_basis && (
          <div className="basis-details">
            {groups.length > 0 ? (
              <div className="table-scroll">
                <table className="basis-table">
                  <thead>
                    <tr>
                      <th>Evidence group</th>
                      <th>Rules</th>
                      <th>Raw</th>
                      <th>Applied (cap)</th>
                    </tr>
                  </thead>
                  <tbody>
                    {groups.map((group) => (
                      <tr key={group.group_id}>
                        <td>{group.group_label}</td>
                        <td className="mono-cell">{group.rule_ids.join(', ')}</td>
                        <td className="mono-cell">{group.raw_points}</td>
                        <td className="mono-cell">
                          {group.applied_points} / {group.cap}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="muted-note">No deterministic evidence groups contributed points.</p>
            )}
          </div>
        )}
      </section>
    );
  }

  return (
    <section
      className={`panel-card risk-card risk-card--${tone}`}
      aria-labelledby="risk-heading"
    >
      <div className="panel-header-row">
        <div>
          <span className="section-eyebrow">HEURISTIC WARNING ASSESSMENT</span>
          <h2 id="risk-heading" className="panel-title">
            {riskAssessment.category_label}
          </h2>
        </div>

        <div className="overview-badge-group">
          <span className={`risk-badge risk-badge--${tone}`}>
            <RiskLevelIcon riskLevel={riskAssessment.risk_level} />
            <span>{formatRiskPredictionLabel(riskAssessment.risk_level)}</span>
          </span>
          <TooltipHint
            text={riskAssessment.uncertainty_note}
            label="Heuristic score and ML uncertainty details"
            position="bottom"
          />
        </div>
      </div>

      <div className="score-showcase">
        <div className="score-numeric-block">
          <span className="score-value">{riskAssessment.score}</span>
          <span className="score-max">/ {maxScore}</span>
          <span className="score-caption">Heuristic warning score (not a probability)</span>
        </div>

        <div className="score-meter-wrap">
          <div
            className="score-meter-track"
            role="progressbar"
            aria-label="Heuristic risk warning score"
            aria-valuemin={0}
            aria-valuemax={maxScore}
            aria-valuenow={riskAssessment.score}
          >
            <div
              className={`score-meter-fill score-meter-fill--${tone}`}
              style={{ width: `${pct}%` }}
            />
          </div>
          <div className="score-scale-ticks" aria-hidden="true">
            <span>0 Low</span>
            <span>25 Moderate</span>
            <span>50 High</span>
            <span>75 Very High</span>
            <span>100</span>
          </div>
        </div>
      </div>

      <p className="risk-summary">{riskAssessment.summary}</p>

      <div className="score-breakdown-grid">
        <div className="metric-box">
          <span className="metric-label">Deterministic rules</span>
          <span className="metric-value">{riskAssessment.deterministic_score} pts</span>
        </div>
        <div className="metric-box">
          <span className="metric-label">Advisory ML signal</span>
          <span className="metric-value">
            {riskAssessment.ml_signal_status === 'available'
              ? `+${riskAssessment.ml_score_contribution} pts`
              : 'Unavailable (not applied)'}
          </span>
        </div>
        <div className="metric-box">
          <span className="metric-label">External reputation</span>
          <span className="metric-value">Reported separately</span>
        </div>
      </div>

      <div className="basis-toggle-wrap">
        <div className="basis-toggle-row">
          <button
            type="button"
            className="text-toggle-btn"
            onClick={() => setShowBasis((prev) => !prev)}
            aria-expanded={showBasis}
          >
            <span>Score calculation breakdown</span>
            {showBasis ? (
              <ChevronUp size={15} aria-hidden="true" />
            ) : (
              <ChevronDown size={15} aria-hidden="true" />
            )}
          </button>
          <TooltipHint
            text={riskAssessment.scoring_basis?.explanation}
            label="How heuristic and ML points are combined"
            position="top"
          />
        </div>

        {showBasis && riskAssessment.scoring_basis && (
          <div className="basis-details">
            {groups.length > 0 ? (
              <div className="table-scroll">
                <table className="basis-table">
                  <thead>
                    <tr>
                      <th>Evidence group</th>
                      <th>Rules</th>
                      <th>Raw</th>
                      <th>Applied (cap)</th>
                    </tr>
                  </thead>
                  <tbody>
                    {groups.map((group) => (
                      <tr key={group.group_id}>
                        <td>{group.group_label}</td>
                        <td className="mono-cell">{group.rule_ids.join(', ')}</td>
                        <td className="mono-cell">{group.raw_points}</td>
                        <td className="mono-cell">
                          {group.applied_points} / {group.cap}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="muted-note">No deterministic evidence groups contributed points.</p>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
