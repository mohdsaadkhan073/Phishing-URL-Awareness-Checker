import { EyeOff, GlobeLock, Loader2, RotateCcw, Search, ShieldCheck } from 'lucide-react';

const SAMPLE_URLS = [
  {
    id: 'ordinary',
    label: 'Ordinary sample',
    url: 'https://www.wikipedia.org',
  },
  {
    id: 'suspicious',
    label: 'Suspicious synthetic sample',
    url: 'http://paypal-login.security-check.example.com/verify-account',
  },
];

export default function UrlAnalyzerForm({
  urlInput,
  onUrlChange,
  includeReputation,
  onIncludeReputationChange,
  validationError,
  isLoading,
  onSubmit,
  onReset,
  onLoadSample,
}) {
  return (
    <section id="inspector" className="analyzer-panel" aria-labelledby="hero-heading">
      <div className="hero-block">
        <div className="eyebrow-row">
          <span className="eyebrow-tag">STATIC URL INSPECTION</span>
          <span className="eyebrow-meta">
            <EyeOff size={14} aria-hidden="true" />
            <span>Zero page fetching or execution</span>
          </span>
        </div>
        <h1 id="hero-heading" className="hero-title">
          Don&apos;t trust the link. Inspect it.
        </h1>
        <p className="hero-subtitle">
          Understand what hides behind suspicious-looking URLs. Examine warning signs
          before sharing sensitive information.
        </p>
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

        <div className="consent-box">
          <div className="consent-control-row">
            <input
              id="reputation-consent-toggle"
              type="checkbox"
              className="consent-checkbox"
              checked={includeReputation}
              onChange={(event) => onIncludeReputationChange(event.target.checked)}
              disabled={isLoading}
            />
            <label htmlFor="reputation-consent-toggle" className="consent-label">
              <GlobeLock size={16} aria-hidden="true" />
              <span>Check existing VirusTotal reputation (optional, off by default)</span>
            </label>
          </div>
          <p className="consent-disclosure">
            When enabled, the submitted URL identifier is disclosed to VirusTotal (a third-party
            service) to check for an existing reputation report. PHISH//GUARD never submits URLs for
            new scans, automatically skips URLs containing embedded credentials, and does not
            guarantee higher accuracy when enabled.
          </p>
        </div>

        <div className="samples-row" aria-label="Sample demonstration URLs">
          <span className="samples-label">
            <ShieldCheck size={14} aria-hidden="true" />
            <span>Load sample input:</span>
          </span>
          <div className="samples-buttons">
            {SAMPLE_URLS.map((sample) => (
              <button
                key={sample.id}
                type="button"
                className="sample-chip"
                onClick={() => onLoadSample(sample.url)}
                disabled={isLoading}
              >
                {sample.label}
              </button>
            ))}
          </div>
        </div>
      </form>
    </section>
  );
}
