import { AlertOctagon, AlertTriangle, CheckCircle2, Info } from 'lucide-react';

function getSeverityMeta(severity) {
  switch (severity) {
    case 'high':
      return { label: 'High', tone: 'high', Icon: AlertOctagon };
    case 'medium':
      return { label: 'Medium', tone: 'moderate', Icon: AlertTriangle };
    case 'low':
      return { label: 'Low', tone: 'info', Icon: Info };
    default:
      return { label: 'Info', tone: 'neutral', Icon: Info };
  }
}

function formatEvidenceEntries(evidence) {
  if (!evidence || typeof evidence !== 'object') {
    return [];
  }
  return Object.entries(evidence)
    .filter(([, val]) => val !== null && val !== undefined && val !== '' && (!Array.isArray(val) || val.length > 0))
    .map(([key, val]) => ({
      key: key.replace(/_/g, ' '),
      value: Array.isArray(val) ? val.join(', ') : String(val),
    }));
}

export default function FindingsPanel({ findings = [], explanations = [] }) {
  const findingsByRule = new Map();
  findings.forEach((finding) => {
    if (!findingsByRule.has(finding.rule_id)) {
      findingsByRule.set(finding.rule_id, finding);
    }
  });

  const items =
    explanations.length > 0
      ? explanations.map((exp, idx) => ({
          key: `${exp.rule_id}-${idx}`,
          ruleId: exp.rule_id,
          title: exp.title,
          severity: exp.importance,
          whatDetected: exp.what_was_detected,
          whySuspicious: exp.why_suspicious,
          whatCareful: exp.what_to_be_careful_about,
          scoreContribution: exp.score_contribution,
          evidence: findings[idx]?.evidence || findingsByRule.get(exp.rule_id)?.evidence,
        }))
      : findings.map((f, idx) => ({
          key: `${f.rule_id}-${idx}`,
          ruleId: f.rule_id,
          title: f.title,
          severity: f.severity,
          whatDetected: f.description,
          whySuspicious: '',
          whatCareful: f.recommendation,
          scoreContribution: null,
          evidence: f.evidence,
        }));

  return (
    <section className="panel-card" aria-labelledby="findings-heading">
      <div className="panel-header-row">
        <div>
          <span className="section-eyebrow">DETERMINISTIC RULE CHECKS</span>
          <h2 id="findings-heading" className="panel-title">
            Detected Warning Signs ({items.length})
          </h2>
        </div>
      </div>

      {items.length === 0 ? (
        <div className="empty-findings-box">
          <CheckCircle2 size={20} className="tone-low" aria-hidden="true" />
          <div>
            <p className="empty-findings-title">No common static URL warning signs detected.</p>
            <p className="empty-findings-sub">
              Absence of structural warnings does not prove the destination is safe. Newly
              registered or compromised sites can look clean in the URL string alone.
            </p>
          </div>
        </div>
      ) : (
        <ul className="findings-list">
          {items.map((item) => {
            const { label, tone, Icon } = getSeverityMeta(item.severity);
            const evidenceEntries = formatEvidenceEntries(item.evidence);
            return (
              <li key={item.key} className={`finding-item finding-item--${tone}`}>
                <div className="finding-top-row">
                  <div className="finding-title-wrap">
                    <span className={`severity-badge severity-badge--${tone}`}>
                      <Icon size={13} aria-hidden="true" />
                      <span>{label}</span>
                    </span>
                    <h3 className="finding-title">{item.title}</h3>
                  </div>
                  <div className="finding-meta-right">
                    <span className="rule-id-pill">{item.ruleId}</span>
                    {typeof item.scoreContribution === 'number' && (
                      <span className="pts-pill">+{item.scoreContribution} pts</span>
                    )}
                  </div>
                </div>

                <div className="finding-body">
                  <p>
                    <strong className="finding-label">What was detected: </strong>
                    {item.whatDetected}
                  </p>
                  {item.whySuspicious && (
                    <p>
                      <strong className="finding-label">Why it matters: </strong>
                      {item.whySuspicious}
                    </p>
                  )}
                  <p>
                    <strong className="finding-label">What to be careful about: </strong>
                    {item.whatCareful}
                  </p>
                </div>

                {evidenceEntries.length > 0 && (
                  <div className="evidence-row" aria-label="Observed URL evidence">
                    {evidenceEntries.map((entry) => (
                      <span key={entry.key} className="evidence-chip">
                        <span className="evidence-key">{entry.key}:</span>{' '}
                        <span className="mono-inline">{entry.value}</span>
                      </span>
                    ))}
                  </div>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
