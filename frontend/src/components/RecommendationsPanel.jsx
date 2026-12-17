import { CheckSquare } from 'lucide-react';
import TooltipHint from './TooltipHint';

export default function RecommendationsPanel({ recommendations = [], disclaimer }) {
  return (
    <section className="panel-card" aria-labelledby="recommendations-heading">
      <div className="panel-header-row">
        <div>
          <span className="section-eyebrow">SAFE BROWSING GUIDANCE</span>
          <h2 id="recommendations-heading" className="panel-title">
            Recommended Precautions
          </h2>
        </div>
        <div className="overview-badge-group">
          <TooltipHint
            text={disclaimer}
            label="Analysis disclaimer and scope limits"
            position="top"
          />
          <CheckSquare size={18} className="panel-icon" aria-hidden="true" />
        </div>
      </div>

      {recommendations.length > 0 && (
        <ul className="recommendations-list">
          {recommendations.map((rec, index) => (
            <li key={index} className="recommendation-item">
              <span className="rec-bullet" aria-hidden="true" />
              <span>{rec}</span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
