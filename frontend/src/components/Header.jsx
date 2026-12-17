import { Activity, BookOpen, Lock, RefreshCw } from 'lucide-react';
import ThreatScanIcon from './ThreatScanIcon';

export default function Header({
  healthState,
  onRetryHealth,
  onOpenMethodology,
  onOpenPrivacy,
}) {
  const statusLabel =
    healthState.status === 'ok'
      ? 'API Online'
      : healthState.status === 'checking'
        ? 'Checking API'
        : healthState.status === 'unconfigured'
          ? 'API Unconfigured'
          : 'API Offline';

  const statusTone =
    healthState.status === 'ok'
      ? 'status-pill--ok'
      : healthState.status === 'checking'
        ? 'status-pill--checking'
        : healthState.status === 'unconfigured'
          ? 'status-pill--unconfigured'
          : 'status-pill--offline';

  return (
    <header className="site-header">
      <div className="container header-inner">
        <a href="#inspector" className="brand-group">
          <span className="brand-mark" aria-hidden="true">
            <ThreatScanIcon size={21} />
          </span>
          <span className="brand-name">ThreatScan</span>
        </a>

        <nav className="header-nav" aria-label="Primary">
          <a href="#inspector" className="nav-link">
            Inspector
          </a>
          <button
            type="button"
            className="nav-button"
            onClick={onOpenMethodology}
          >
            <BookOpen size={15} aria-hidden="true" />
            <span>Methodology</span>
          </button>
          <button
            type="button"
            className="nav-button"
            onClick={onOpenPrivacy}
          >
            <Lock size={15} aria-hidden="true" />
            <span>Privacy &amp; Limits</span>
          </button>

          <div className="api-status-group">
            <span
              className={`status-pill ${statusTone}`}
              role="status"
              aria-live="polite"
              title={healthState.detail || statusLabel}
            >
              <Activity size={13} aria-hidden="true" />
              <span>{statusLabel}</span>
            </span>
            {healthState.status !== 'ok' && (
              <button
                type="button"
                className="icon-btn"
                onClick={onRetryHealth}
                aria-label="Retry backend health check"
                title="Retry backend health check"
                disabled={healthState.status === 'checking'}
              >
                <RefreshCw
                  size={14}
                  className={healthState.status === 'checking' ? 'spin' : ''}
                  aria-hidden="true"
                />
              </button>
            )}
          </div>
        </nav>
      </div>
    </header>
  );
}
