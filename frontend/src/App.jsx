import { useCallback, useEffect, useRef, useState } from 'react';
import Footer from './components/Footer';
import Header from './components/Header';
import HistoryPage from './components/HistoryPage';
import InfoModal from './components/InfoModal';
import NotificationBanner from './components/NotificationBanner';
import ResultSummaryCard from './components/ResultSummaryCard';
import ResultsModal from './components/ResultsModal';
import ThreatScanIcon from './components/ThreatScanIcon';
import UrlAnalyzerForm from './components/UrlAnalyzerForm';
import { analyzeUrl, checkBackendHealth } from './services/api';
import { validateUrlInput } from './utils/urlValidation';
import './App.css';

export default function App() {
  const [activePage, setActivePage] = useState('inspector');
  const [urlInput, setUrlInput] = useState('');
  const [includeReputation, setIncludeReputation] = useState(false);
  const [validationError, setValidationError] = useState(null);
  const [isLoading, setIsLoading] = useState(false);
  const [notification, setNotification] = useState(null);
  const [analysisResult, setAnalysisResult] = useState(null);
  const [modalAnalysis, setModalAnalysis] = useState(null);
  const [isResultsModalOpen, setIsResultsModalOpen] = useState(false);
  const [activeModal, setActiveModal] = useState(null);
  const [healthState, setHealthState] = useState({
    status: 'checking',
    detail: 'Checking backend API status...',
  });

  const requestAbortRef = useRef(null);

  const runHealthCheck = useCallback(async () => {
    setHealthState({ status: 'checking', detail: 'Checking backend API status...' });
    const result = await checkBackendHealth();
    setHealthState({
      status: result.reachable ? 'ok' : result.status,
      detail: result.detail || (result.reachable ? 'Backend API reachable' : 'Offline'),
    });
    if (result.status === 'unconfigured') {
      setNotification({
        type: 'error',
        title: 'API Configuration Required',
        message: result.detail,
      });
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    checkBackendHealth({ signal: controller.signal })
      .then((result) => {
        setHealthState({
          status: result.reachable ? 'ok' : result.status,
          detail: result.detail || (result.reachable ? 'Backend API reachable' : 'Offline'),
        });
        if (result.status === 'unconfigured') {
          setNotification({
            type: 'error',
            title: 'API Configuration Required',
            message: result.detail,
          });
        }
      })
      .catch((err) => {
        if (err && err.name === 'AbortError') {
          return;
        }
        setHealthState({ status: 'offline', detail: 'Backend API is unreachable.' });
      });

    return () => {
      controller.abort();
      if (requestAbortRef.current) {
        requestAbortRef.current.abort();
      }
    };
  }, []);

  function handleUrlChange(nextValue) {
    setUrlInput(nextValue);
    if (validationError) {
      setValidationError(null);
    }
  }

  function handleReset() {
    if (requestAbortRef.current) {
      requestAbortRef.current.abort();
      requestAbortRef.current = null;
    }
    setIsLoading(false);
    setUrlInput('');
    setValidationError(null);
    setNotification(null);
    setAnalysisResult(null);
    setModalAnalysis(null);
    setIsResultsModalOpen(false);
  }

  async function handleSubmit(event) {
    event.preventDefault();
    if (isLoading) {
      return;
    }

    const clientError = validateUrlInput(urlInput);
    if (clientError) {
      setValidationError(clientError);
      setNotification(null);
      return;
    }

    if (requestAbortRef.current) {
      requestAbortRef.current.abort();
    }
    const controller = new AbortController();
    requestAbortRef.current = controller;

    setValidationError(null);
    setNotification(null);
    setAnalysisResult(null);
    setModalAnalysis(null);
    setIsResultsModalOpen(false);
    setIsLoading(true);

    try {
      const result = await analyzeUrl({
        url: urlInput,
        includeReputation,
        signal: controller.signal,
      });
      setAnalysisResult(result);
      setModalAnalysis(result);
      setIsResultsModalOpen(true);
      setHealthState({ status: 'ok', detail: 'Backend API reachable' });
    } catch (err) {
      if (err && err.name === 'AbortError') {
        return;
      }
      if (err && err.code === 'VALIDATION_ERROR') {
        setValidationError(err.message);
      } else {
        setNotification({
          type: 'error',
          title: err?.code === 'CONFIG_ERROR' ? 'API Configuration Required' : 'Analysis Failed',
          message:
            err?.message ||
            'An unexpected error occurred while contacting the analysis backend.',
        });
        if (err && err.code === 'CONFIG_ERROR') {
          setHealthState({ status: 'unconfigured', detail: err.message });
        } else if (err && err.code === 'NETWORK_ERROR') {
          setHealthState({ status: 'offline', detail: err.message });
        }
      }
    } finally {
      if (requestAbortRef.current === controller) {
        requestAbortRef.current = null;
      }
      setIsLoading(false);
    }
  }

  function handleOpenModalWithAnalysis(targetAnalysis) {
    setModalAnalysis(targetAnalysis);
    setIsResultsModalOpen(true);
  }

  return (
    <div className="app-shell">
      <a href="#main-content" className="skip-link">
        Skip to main content
      </a>

      <Header
        activePage={activePage}
        onNavigate={(page) => setActivePage(page)}
        healthState={healthState}
        onRetryHealth={() => runHealthCheck()}
        onOpenMethodology={() => setActiveModal('methodology')}
        onOpenPrivacy={() => setActiveModal('privacy')}
      />

      <main id="main-content" className="container main-content">
        {activePage === 'inspector' ? (
          <>
            <UrlAnalyzerForm
              urlInput={urlInput}
              onUrlChange={handleUrlChange}
              includeReputation={includeReputation}
              onIncludeReputationChange={setIncludeReputation}
              validationError={validationError}
              isLoading={isLoading}
              onSubmit={handleSubmit}
              onReset={handleReset}
            />

            <NotificationBanner
              notification={notification}
              onDismiss={() => setNotification(null)}
            />

            {isLoading && (
              <section className="panel-card loading-panel" aria-live="polite">
                <span className="loading-radar" aria-hidden="true">
                  <ThreatScanIcon size={22} className="tone-lime" />
                </span>
                <div>
                  <h2 className="panel-title">Running Static URL Analysis...</h2>
                  <p className="muted-note">
                    Checking recent cache and evaluating syntax, domain structure, heuristic rules,
                    and the offline lexical model. No external webpage is being visited.
                  </p>
                </div>
              </section>
            )}

            {!isLoading && !analysisResult && (
              <section className="panel-card empty-state-panel" aria-labelledby="empty-state-heading">
                <div className="panel-header-row">
                  <div>
                    <span className="section-eyebrow">HOW INSPECTION WORKS</span>
                    <h2 id="empty-state-heading" className="panel-title">
                      Ready to Inspect a Link Safely
                    </h2>
                  </div>
                  <ThreatScanIcon size={20} className="panel-icon tone-lime" />
                </div>

                <div className="how-grid">
                  <div className="how-step">
                    <span className="how-num">01</span>
                    <h3 className="how-title">Static URL Parsing</h3>
                    <p className="how-desc">
                      Inspects scheme, IP literals, authority delimiters, punycode, subdomains, and
                      public suffixes offline without visiting or resolving the target host.
                    </p>
                  </div>
                  <div className="how-step">
                    <span className="how-num">02</span>
                    <h3 className="how-title">Rules &amp; Advisory ML</h3>
                    <p className="how-desc">
                      Combines correlation-capped deterministic warning rules with an offline lexical
                      classifier trained on real URLs, explaining uncertainty clearly.
                    </p>
                  </div>
                  <div className="how-step">
                    <span className="how-num">03</span>
                    <h3 className="how-title">Cache &amp; History</h3>
                    <p className="how-desc">
                      Reuses recent analyses within a 120-second window and stores privacy-redacted
                      inspections persistently in SQLite history.
                    </p>
                  </div>
                </div>
              </section>
            )}

            {!isLoading && analysisResult && (
              <div className="results-stack" aria-live="polite">
                <ResultSummaryCard
                  analysis={analysisResult}
                  onOpenDetails={() => handleOpenModalWithAnalysis(analysisResult)}
                />
              </div>
            )}
          </>
        ) : (
          <HistoryPage onOpenAnalysis={handleOpenModalWithAnalysis} />
        )}
      </main>

      <Footer
        onOpenMethodology={() => setActiveModal('methodology')}
        onOpenPrivacy={() => setActiveModal('privacy')}
      />

      <ResultsModal
        isOpen={isResultsModalOpen}
        analysis={modalAnalysis}
        onClose={() => setIsResultsModalOpen(false)}
      />

      <InfoModal
        isOpen={activeModal === 'methodology'}
        title="Detection & Scoring Methodology"
        subtitle="How ThreatScan evaluates URLs statically without visiting them"
        onClose={() => setActiveModal(null)}
      >
        <div className="modal-copy">
          <h3>1. Static URL Validation &amp; Parsing</h3>
          <p>
            Only explicit HTTP and HTTPS addresses are accepted. Unsafe schemes such as{' '}
            <code>javascript:</code>, <code>file:</code>, and <code>data:</code> are rejected.
            Registered domains and subdomains are extracted using an offline Public Suffix List
            snapshot rather than naive dot splitting.
          </p>
          <h3>2. Correlation-Capped Deterministic Rules</h3>
          <p>
            Static rules examine IP hostnames, embedded authority <code>@</code> credentials,
            punycode and mixed-script homographs, subdomain depth, conservative brand lookalikes,
            URL shorteners, unusual TLDs, URL length, unencrypted HTTP, and path/query redirect
            patterns. Related rules are grouped and capped so one URL trait cannot inflate the
            heuristic score.
          </p>
          <h3>3. Advisory Offline ML Signal</h3>
          <p>
            A calibrated HistGradientBoosting classifier inspects 34 bias-reduced lexical features
            offline. It contributes 0 to 15 advisory points when phishing-like and 0 points when
            benign-like or unavailable, so it never erases deterministic findings.
          </p>
          <h3>4. Score Thresholds</h3>
          <ul>
            <li>0–24: Low apparent risk (never a guarantee of safety)</li>
            <li>25–49: Moderate risk</li>
            <li>50–74: High risk</li>
            <li>75–100: Very high risk</li>
          </ul>
        </div>
      </InfoModal>

      <InfoModal
        isOpen={activeModal === 'privacy'}
        title="Privacy, External Disclosure & Limitations"
        subtitle="What this tool does and does not do"
        onClose={() => setActiveModal(null)}
      >
        <div className="modal-copy">
          <h3>No Website Visits or Script Execution</h3>
          <p>
            ThreatScan never opens submitted URLs, never follows HTTP redirects, never executes
            remote JavaScript, and never stores submitted URLs in browser local or session storage.
          </p>
          <h3>Two-Minute Cache &amp; Redacted SQLite History</h3>
          <p>
            Completed analyses are cached for 120 seconds (configured via{' '}
            <code>CACHE_TTL_SECONDS</code>) and recorded in the backend SQLite history database.
            Embedded credentials and sensitive query/fragment parameters are automatically masked or
            redacted before persistence.
          </p>
          <h3>Optional VirusTotal Reputation Disclosure</h3>
          <p>
            External reputation lookup is disabled by default. When you explicitly enable the
            VirusTotal opt-in toggle, the normalized URL identifier is sent to VirusTotal&apos;s
            read-only report lookup endpoint (<code>GET /api/v3/urls/&#123;id&#125;</code>).
            ThreatScan never submits URLs for new scans and automatically skips external lookup
            (<code>skipped_sensitive_url</code>) if embedded credentials or sensitive query/fragment
            parameters are detected.
          </p>
          <h3>Important Limitations</h3>
          <p>
            No heuristic tool can guarantee phishing detection. Legitimate sites can trigger
            contextual warnings (such as login paths or long URLs), while newly registered or
            compromised legitimate hosts can look structurally clean. Always verify sensitive
            destinations independently via trusted bookmarks.
          </p>
        </div>
      </InfoModal>
    </div>
  );
}
