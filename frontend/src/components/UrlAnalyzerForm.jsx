import { useEffect, useState } from 'react';
import { EyeOff, GlobeLock, Info, Loader2, RotateCcw, Search } from 'lucide-react';
import ThreatScanIcon from './ThreatScanIcon';

const HERO_HEADLINE = "Don't trust the link. Inspect it.";

export default function UrlAnalyzerForm({
  urlInput,
  onUrlChange,
  includeReputation,
  onIncludeReputationChange,
  validationError,
  isLoading,
  onSubmit,
  onReset,
}) {
  const prefersReducedMotion =
    typeof window !== 'undefined' &&
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  const [typedLength, setTypedLength] = useState(
    prefersReducedMotion ? HERO_HEADLINE.length : 0
  );

  useEffect(() => {
    if (prefersReducedMotion) {
      return undefined;
    }

    const startTimeout = window.setTimeout(() => {
      setTypedLength(0);
    }, 0);

    const interval = window.setInterval(() => {
      setTypedLength((prev) => {
        if (prev >= HERO_HEADLINE.length) {
          window.clearInterval(interval);
          return prev;
        }
        return prev + 1;
      });
    }, 58);

    return () => {
      window.clearTimeout(startTimeout);
      window.clearInterval(interval);
    };
  }, [prefersReducedMotion]);

  const displayedHeadline = prefersReducedMotion
    ? HERO_HEADLINE
    : HERO_HEADLINE.slice(0, typedLength);
  const isTyping = !prefersReducedMotion && typedLength < HERO_HEADLINE.length;

  return (
    <section id="inspector" className="analyzer-panel" aria-labelledby="hero-heading">
      <div className="hero-block">
        <div className="eyebrow-row">
          <span className="eyebrow-tag">
            <ThreatScanIcon size={14} className="eyebrow-icon" />
            <span>STATIC URL INSPECTION</span>
          </span>
          <span className="eyebrow-meta">
            <EyeOff size={14} aria-hidden="true" />
            <span>Zero page fetching or execution</span>
          </span>
        </div>

        <h1
          id="hero-heading"
          className={`hero-title ${isTyping ? 'hero-title--typing' : 'hero-title--ready'}`}
          aria-label={HERO_HEADLINE}
        >
          <span className="hero-title-text" aria-hidden="true">
            {displayedHeadline}
          </span>
          <span className="typewriter-cursor" aria-hidden="true" />
        </h1>
      </div>

      <form className="analyzer-form" onSubmit={onSubmit} noValidate>
        <div className="form-field">
          <label htmlFor="url-input" className="field-label">
            Target URL (HTTP or HTTPS)
          </label>
          <div className="input-action-row">
            <input
              id="url-input"
              name="url"
              type="text"
              inputMode="url"
              autoComplete="off"
              spellCheck={false}
              className={`url-input ${validationError ? 'url-input--error' : ''}`}
              placeholder="https://example.com/login"
              value={urlInput}
              onChange={(event) => onUrlChange(event.target.value)}
              aria-invalid={Boolean(validationError)}
              aria-describedby="url-input-help url-input-error"
              disabled={isLoading}
            />
            <div className="form-buttons">
              <button
                type="submit"
                className="btn btn-primary"
                disabled={isLoading}
              >
                {isLoading ? (
                  <>
                    <Loader2 size={16} className="spin" aria-hidden="true" />
                    <span>Analyzing...</span>
                  </>
                ) : (
                  <>
                    <Search size={16} aria-hidden="true" />
                    <span>Analyze URL</span>
                  </>
                )}
              </button>
              <button
                type="button"
                className="btn btn-secondary"
                onClick={onReset}
                disabled={isLoading && !urlInput}
              >
                <RotateCcw size={15} aria-hidden="true" />
                <span>Clear</span>
              </button>
            </div>
          </div>

          <p id="url-input-help" className="field-help">
            Paste a complete address including <code>http://</code> or <code>https://</code>.
            Submitted URLs are never visited, crawled, or previewed.
          </p>

          {validationError && (
            <p id="url-input-error" className="field-error" role="alert">
              {validationError}
            </p>
          )}
        </div>

        <div className={`consent-box ${includeReputation ? 'consent-box--active' : ''}`}>
          <div className="consent-control-row">
            <label
              htmlFor="reputation-consent-toggle"
              className={`consent-toggle-wrap ${isLoading ? 'is-disabled' : ''}`}
            >
              <input
                id="reputation-consent-toggle"
                type="checkbox"
                role="switch"
                className="toggle-input"
                checked={includeReputation}
                onChange={(event) => onIncludeReputationChange(event.target.checked)}
                aria-describedby="vt-consent-tooltip"
                disabled={isLoading}
              />
              <span className="toggle-track" aria-hidden="true">
                <span className="toggle-thumb" />
              </span>
              <span className="consent-label">
                <GlobeLock size={16} aria-hidden="true" />
                <span>Check existing VirusTotal reputation</span>
                <span className={`toggle-state-pill ${includeReputation ? 'is-on' : ''}`}>
                  {includeReputation ? 'ON' : 'OFF'}
                </span>
              </span>
            </label>

            <span className="tooltip-anchor">
              <button
                type="button"
                className="tooltip-trigger"
                aria-label="VirusTotal privacy disclosure details"
                aria-describedby="vt-consent-tooltip"
              >
                <Info size={15} aria-hidden="true" />
              </button>
              <span id="vt-consent-tooltip" role="tooltip" className="hover-tooltip">
                When enabled, the submitted URL identifier is disclosed to VirusTotal (a third-party
                service) to check for an existing reputation report. ThreatScan never submits URLs
                for new scans, automatically skips URLs containing embedded credentials or sensitive
                parameters, and does not guarantee higher accuracy when enabled.
              </span>
            </span>
          </div>
        </div>
      </form>
    </section>
  );
}
