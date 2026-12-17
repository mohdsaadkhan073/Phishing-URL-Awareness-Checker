import {
  AlertTriangle,
  Clock,
  EyeOff,
  Globe,
  HelpCircle,
  KeyRound,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
} from 'lucide-react';

function getReputationMeta(reputation) {
  const status = reputation.status;
  const mal = reputation.stats ? reputation.stats.malicious : 0;
  const susp = reputation.stats ? reputation.stats.suspicious : 0;

  switch (status) {
    case 'found':
      if (mal > 0) {
        return { label: 'Flagged by Engines', tone: 'very-high', Icon: ShieldAlert };
      }
      if (susp > 0) {
        return { label: 'Marked Suspicious', tone: 'moderate', Icon: AlertTriangle };
      }
      return { label: '0 Detections Reported', tone: 'low', Icon: ShieldCheck };
    case 'not_found':
      return { label: 'No Report Found', tone: 'info', Icon: HelpCircle };
    case 'not_requested':
      return { label: 'Not Requested (Opt-in Off)', tone: 'neutral', Icon: EyeOff };
    case 'not_configured':
      return { label: 'Not Configured', tone: 'neutral', Icon: KeyRound };
    case 'skipped_sensitive_url': {
      const summaryLower = (reputation.summary || '').toLowerCase();
      return {
        label:
          summaryLower.includes('query') || summaryLower.includes('fragment')
            ? 'Skipped (Sensitive Parameters)'
            : 'Skipped (Embedded Credentials)',
        tone: 'info',
        Icon: KeyRound,
      };
    }
    case 'rate_limited':
      return { label: 'Rate Limited', tone: 'moderate', Icon: Clock };
    case 'timeout':
      return { label: 'Lookup Timed Out', tone: 'moderate', Icon: Clock };
    case 'unavailable':
      return { label: 'Provider Unavailable', tone: 'neutral', Icon: ShieldOff };
    case 'error':
      return { label: 'Lookup Error', tone: 'moderate', Icon: AlertTriangle };
    default:
      return { label: 'Unknown Status', tone: 'neutral', Icon: Globe };
  }
}

export default function ReputationCard({ reputation }) {
  if (!reputation) {
    return null;
  }

  const { label, tone, Icon } = getReputationMeta(reputation);
  const stats = reputation.stats;
  const formattedDate = reputation.last_analysis_utc
    ? reputation.last_analysis_utc.replace('T', ' ').slice(0, 19) + ' UTC'
    : null;

  return (
    <section className="panel-card" aria-labelledby="reputation-heading">
      <div className="panel-header-row">
        <div>
          <span className="section-eyebrow">EXTERNAL THREAT INTELLIGENCE</span>
          <h2 id="reputation-heading" className="panel-title">
            VirusTotal Reputation
          </h2>
        </div>
        <span className={`severity-badge severity-badge--${tone}`}>
          <Icon size={14} aria-hidden="true" />
          <span>{label}</span>
        </span>
      </div>

      <div className="signal-copy">
        <p className="signal-summary">{reputation.summary}</p>
        {reputation.interpretation && (
          <p className="signal-interpretation">{reputation.interpretation}</p>
        )}
      </div>

      {reputation.status === 'found' && stats && (
        <div className="vt-stats-block">
          <div className="vt-stats-grid">
            <div className="vt-stat">
              <span className="vt-stat-label">Malicious</span>
              <span className={`vt-stat-val ${stats.malicious > 0 ? 'tone-very-high' : ''}`}>
                {stats.malicious}
              </span>
            </div>
            <div className="vt-stat">
              <span className="vt-stat-label">Suspicious</span>
              <span className={`vt-stat-val ${stats.suspicious > 0 ? 'tone-moderate' : ''}`}>
                {stats.suspicious}
              </span>
            </div>
            <div className="vt-stat">
              <span className="vt-stat-label">Harmless</span>
              <span className="vt-stat-val">{stats.harmless}</span>
            </div>
            <div className="vt-stat">
              <span className="vt-stat-label">Undetected</span>
              <span className="vt-stat-val">{stats.undetected}</span>
            </div>
            <div className="vt-stat">
              <span className="vt-stat-label">Total Engines</span>
              <span className="vt-stat-val">{stats.total_engines}</span>
            </div>
          </div>
          <div className="vt-meta-row">
            {formattedDate && (
              <span>
                Last analyzed: <span className="mono-inline">{formattedDate}</span>
              </span>
            )}
            {reputation.cached && <span className="rule-id-pill">Cached result</span>}
          </div>
        </div>
      )}
    </section>
  );
}
