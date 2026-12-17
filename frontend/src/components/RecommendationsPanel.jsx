import { CheckSquare, Info } from 'lucide-react';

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
        <CheckSquare size={18} className="panel-icon" aria-hidden="true" />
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

      {disclaimer && (
        <div className="disclaimer-box">
          <Info size={16} className="disclaimer-icon" aria-hidden="true" />
          <p className="disclaimer-text">{disclaimer}</p>
        </div>
      )}
    </section>
  );
}
