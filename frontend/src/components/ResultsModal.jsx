import { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Cpu,
  Database,
  Download,
  Globe,
  Info,
  ListChecks,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  X,
} from 'lucide-react';
import { downloadAnalysisPdf } from '../utils/pdfReport';
import {
  formatCacheLabel,
  formatMlShortLabel,
  formatReputationShortLabel,
  formatRiskPredictionLabel,
  formatUtcTimestamp,
  getOverallVerdictHeading,
} from '../utils/statusLabels';
import { getRiskTokenKey } from '../utils/urlValidation';
import FindingsPanel from './FindingsPanel';
import MlAssessmentCard from './MlAssessmentCard';
import ParsedUrlSummary from './ParsedUrlSummary';
import RecommendationsPanel from './RecommendationsPanel';
import ReputationCard from './ReputationCard';
import RiskAssessmentCard from './RiskAssessmentCard';
import ThreatScanIcon from './ThreatScanIcon';
import TooltipHint from './TooltipHint';

const FOCUSABLE_SELECTOR =
  'a[href], button:not([disabled]), textarea:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])';

const CLOSE_ANIMATION_MS = 210;

const TABS = [
  { id: 'overview', label: 'Overview', Icon: ThreatScanIcon },
  { id: 'url', label: 'URL Analysis', Icon: Globe },
  { id: 'findings', label: 'Security Findings', Icon: AlertTriangle },
  { id: 'ml', label: 'Machine Learning', Icon: Cpu },
  { id: 'reputation', label: 'Reputation', Icon: ShieldCheck },
  { id: 'recommendations', label: 'Recommendations & Score', Icon: ListChecks },
];

function VerdictIcon({ riskLevel }) {
  switch (riskLevel) {
    case 'Low':
      return <ShieldCheck size={20} aria-hidden="true" />;
    case 'Moderate':
      return <AlertTriangle size={20} aria-hidden="true" />;
    case 'High':
      return <ShieldAlert size={20} aria-hidden="true" />;
    case 'Very High':
      return <ShieldX size={20} aria-hidden="true" />;
    default:
      return <Info size={20} aria-hidden="true" />;
  }
}

export default function ResultsModal({ isOpen, analysis, onClose }) {
  const [rendered, setRendered] = useState(isOpen);
  const [isClosing, setIsClosing] = useState(false);
  const [activeTab, setActiveTab] = useState('overview');

  const dialogRef = useRef(null);
  const closeButtonRef = useRef(null);
  const tabRefs = useRef({});
  const closeTimerRef = useRef(null);
  const previousFocusRef = useRef(null);
  const renderedRef = useRef(isOpen);
  const isClosingRef = useRef(false);
  const onCloseRef = useRef(onClose);

  useEffect(() => {
    onCloseRef.current = onClose;
  }, [onClose]);

  const startClose = useCallback((notifyParent) => {
    if (isClosingRef.current || !renderedRef.current) {
      return;
    }
    const reduced =
      typeof window !== 'undefined' &&
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    if (reduced) {
      isClosingRef.current = false;
      renderedRef.current = false;
      setIsClosing(false);
      setRendered(false);
      if (notifyParent && onCloseRef.current) {
        onCloseRef.current();
      }
      return;
    }

    isClosingRef.current = true;
    setIsClosing(true);
    closeTimerRef.current = window.setTimeout(() => {
      closeTimerRef.current = null;
      isClosingRef.current = false;
      renderedRef.current = false;
      setIsClosing(false);
      setRendered(false);
      if (notifyParent && onCloseRef.current) {
        onCloseRef.current();
      }
    }, CLOSE_ANIMATION_MS);
  }, []);

  useEffect(() => {
    if (isOpen) {
      if (closeTimerRef.current) {
        window.clearTimeout(closeTimerRef.current);
        closeTimerRef.current = null;
      }
      const frame = window.requestAnimationFrame(() => {
        isClosingRef.current = false;
        renderedRef.current = true;
        setActiveTab('overview');
        setIsClosing(false);
        setRendered(true);
      });
      return () => window.cancelAnimationFrame(frame);
    }

    if (renderedRef.current && !isClosingRef.current) {
      const closeFrame = window.requestAnimationFrame(() => {
        startClose(false);
      });
      return () => window.cancelAnimationFrame(closeFrame);
    }
    return undefined;
  }, [isOpen, startClose]);

  useEffect(() => {
    if (!rendered) {
      return undefined;
    }

    previousFocusRef.current = document.activeElement;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';

    const focusTimer = window.setTimeout(() => {
      if (closeButtonRef.current) {
        closeButtonRef.current.focus();
      }
    }, 20);

    function handleKeyDown(event) {
      if (event.key === 'Escape') {
        event.preventDefault();
        startClose(true);
        return;
      }

      if (event.key === 'Tab' && dialogRef.current) {
        const focusables = Array.from(
          dialogRef.current.querySelectorAll(FOCUSABLE_SELECTOR)
        );
        if (focusables.length === 0) {
          event.preventDefault();
          return;
        }
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (event.shiftKey && document.activeElement === first) {
          event.preventDefault();
          last.focus();
        } else if (!event.shiftKey && document.activeElement === last) {
          event.preventDefault();
          first.focus();
        }
      }
    }

    document.addEventListener('keydown', handleKeyDown);
    return () => {
      window.clearTimeout(focusTimer);
      document.removeEventListener('keydown', handleKeyDown);
      document.body.style.overflow = previousOverflow;
      const target = previousFocusRef.current;
      if (target && typeof target.focus === 'function') {
        target.focus();
      }
    };
  }, [rendered, startClose]);

  useEffect(() => {
    return () => {
      if (closeTimerRef.current) {
        window.clearTimeout(closeTimerRef.current);
      }
    };
  }, []);

  if (!rendered || !analysis) {
    return null;
  }

  const risk = analysis.risk_assessment;
  const tone = getRiskTokenKey(risk.risk_level);
  const pct = Math.max(0, Math.min(100, Math.round((risk.score / risk.max_score) * 100)));
  const cacheStatus = analysis.cache?.status || 'miss';
  const verdict = getOverallVerdictHeading(risk);
  const vtMaliciousCount =
    analysis.reputation?.status === 'found' ? (analysis.reputation.stats?.malicious ?? 0) : 0;

  function handleTabKeyDown(event, index) {
    let nextIndex = null;
    if (event.key === 'ArrowRight') {
      nextIndex = (index + 1) % TABS.length;
    } else if (event.key === 'ArrowLeft') {
      nextIndex = (index - 1 + TABS.length) % TABS.length;
    } else if (event.key === 'Home') {
      nextIndex = 0;
    } else if (event.key === 'End') {
      nextIndex = TABS.length - 1;
    }

    if (nextIndex !== null) {
      event.preventDefault();
      const nextTab = TABS[nextIndex];
      setActiveTab(nextTab.id);
      const nextEl = tabRefs.current[nextTab.id];
      if (nextEl) {
        nextEl.focus();
      }
    }
  }

  return (
    <div
      className={`modal-backdrop ${isClosing ? 'modal-backdrop--closing' : 'modal-backdrop--open'}`}
      onClick={(event) => {
        if (event.target === event.currentTarget) {
          startClose(true);
        }
      }}
    >
      <div
        ref={dialogRef}
        className={`modal-panel modal-panel--wide ${isClosing ? 'modal-panel--pop-out' : 'modal-panel--pop-in'}`}
        role="dialog"
        aria-modal="true"
        aria-labelledby="results-modal-heading"
      >
        <div className="modal-header">
          <div className="modal-title-group">
            <span className="modal-brand-badge" aria-hidden="true">
              <ThreatScanIcon size={18} />
            </span>
            <div className="results-modal-title-wrap">
              <h2 id="results-modal-heading" className="modal-title">
                ThreatScan Detailed Report
              </h2>
              <p className="modal-subtitle mono-wrap">{analysis.parsed_url.normalized_url}</p>
            </div>
          </div>

          <div className="modal-header-actions">
            <button
              type="button"
              className="icon-btn modal-download-btn"
              onClick={() => downloadAnalysisPdf(analysis)}
              aria-label="Download PDF report"
              title="Download PDF report"
            >
              <Download size={18} aria-hidden="true" />
            </button>
            <button
              ref={closeButtonRef}
              type="button"
              className="icon-btn modal-close"
              onClick={() => startClose(true)}
              aria-label="Close detailed report"
            >
              <X size={18} aria-hidden="true" />
            </button>
          </div>
        </div>

        <div className="results-tablist" role="tablist" aria-label="Analysis report sections">
          {TABS.map((tab, idx) => {
            const TabIcon = tab.Icon;
            const selected = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                ref={(el) => {
                  tabRefs.current[tab.id] = el;
                }}
                id={`tab-${tab.id}`}
                type="button"
                role="tab"
                aria-selected={selected}
                aria-controls={`tabpanel-${tab.id}`}
                tabIndex={selected ? 0 : -1}
                className={`results-tab ${selected ? 'results-tab--active' : ''}`}
                onClick={() => setActiveTab(tab.id)}
                onKeyDown={(e) => handleTabKeyDown(e, idx)}
              >
                <TabIcon size={14} aria-hidden="true" />
                <span>{tab.label}</span>
                {tab.id === 'findings' && (
                  <span className="tab-count-pill">{analysis.total_findings}</span>
                )}
              </button>
            );
          })}
        </div>

        <div
          id={`tabpanel-${activeTab}`}
          role="tabpanel"
          aria-labelledby={`tab-${activeTab}`}
          className="modal-body results-modal-body"
        >
          {activeTab === 'overview' && (
            <div className="overview-stack">
              <section className={`panel-card risk-card risk-card--${tone}`}>
                <div className="panel-header-row">
                  <div className="overview-verdict-row">
                    <span className={`verdict-icon-box verdict-icon-box--${tone}`}>
                      <VerdictIcon riskLevel={risk.risk_level} />
                    </span>
                    <div>
                      <span className="section-eyebrow">OVERALL WARNING ASSESSMENT</span>
                      <h3 className="overview-verdict-title">{verdict}</h3>
                    </div>
                  </div>
                  <div className="overview-badge-group">
                    <span className={`risk-badge risk-badge--${tone}`}>
                      <span>{formatRiskPredictionLabel(risk)}</span>
                    </span>
                    <TooltipHint
                      text={risk.uncertainty_note}
                      label="Heuristic score and ML uncertainty details"
                      position="bottom"
                    />
                  </div>
                </div>

                <div className="score-showcase">
                  <div className="score-numeric-block">
                    <span className="score-value">{risk.score}</span>
                    <span className="score-max">/ {risk.max_score}</span>
                    <span className="score-caption">
                      Heuristic warning score ({risk.category_label})
                    </span>
                  </div>
                  <div className="score-meter-wrap">
                    <div
                      className="score-meter-track"
                      role="progressbar"
                      aria-label="Heuristic risk warning score"
                      aria-valuemin={0}
                      aria-valuemax={risk.max_score}
                      aria-valuenow={risk.score}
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

                <p className="risk-summary">{risk.summary}</p>
                {vtMaliciousCount > 0 && (
                  <p className="risk-summary">
                    <strong>External Threat Intelligence Alert:</strong> VirusTotal reported{' '}
                    {vtMaliciousCount} security vendor(s) flagging this URL as malicious. Treat with
                    high caution regardless of local static score.
                  </p>
                )}
              </section>

              <div className="summary-meta-grid">
                <div className="metric-box">
                  <span className="metric-label">ML Signal</span>
                  <span className="metric-value">
                    {formatMlShortLabel(
                      analysis.ml_assessment.status,
                      analysis.ml_assessment.prediction
                    )}
                  </span>
                </div>
                <div className="metric-box">
                  <span className="metric-label">VirusTotal Reputation</span>
                  <span className="metric-value">
                    {formatReputationShortLabel(analysis.reputation)}
                  </span>
                </div>
                <div className="metric-box">
                  <span className="metric-label">Analysis Source</span>
                  <span className="metric-value">
                    {cacheStatus === 'hit' ? (
                      <Clock size={13} aria-hidden="true" />
                    ) : (
                      <Database size={13} aria-hidden="true" />
                    )}{' '}
                    {formatCacheLabel(cacheStatus)}
                  </span>
                </div>
                <div className="metric-box">
                  <span className="metric-label">Snapshot Time</span>
                  <span className="metric-value">
                    {analysis.cache?.cached_at
                      ? formatUtcTimestamp(analysis.cache.cached_at)
                      : 'Fresh inspection'}
                  </span>
                </div>
              </div>

              <div className="results-two-col">
                <section className="panel-card">
                  <span className="section-eyebrow">MAIN INFLUENCING FACTORS</span>
                  <h3 className="panel-title">Key Observations ({analysis.total_findings})</h3>
                  {analysis.explanations.length === 0 ? (
                    <div className="overview-clean-note">
                      <CheckCircle2 size={18} className="tone-low" aria-hidden="true" />
                      <span>
                        No static warning rules were triggered. Legitimacy is not verified — low
                        local scores do not guarantee a website is safe.
                      </span>
                    </div>
                  ) : (
                    <ul className="overview-reasons-list">
                      {analysis.explanations.slice(0, 4).map((item) => (
                        <li key={item.rule_id} className="overview-reason-item">
                          <span className="rec-bullet" aria-hidden="true" />
                          <span>
                            <strong>{item.title}</strong> ({item.importance}, +{item.score_contribution}{' '}
                            pts)
                          </span>
                        </li>
                      ))}
                    </ul>
                  )}
                </section>

                <section className="panel-card">
                  <span className="section-eyebrow">IMPORTANT PRECAUTIONS</span>
                  <h3 className="panel-title">What to Do Next</h3>
                  <ul className="overview-reasons-list">
                    {analysis.recommendations.slice(0, 3).map((rec, i) => (
                      <li key={i} className="overview-reason-item">
                        <span className="rec-bullet" aria-hidden="true" />
                        <span>{rec}</span>
                      </li>
                    ))}
                  </ul>
                </section>
              </div>
            </div>
          )}

          {activeTab === 'url' && <ParsedUrlSummary parsedUrl={analysis.parsed_url} />}

          {activeTab === 'findings' && (
            <FindingsPanel
              findings={analysis.findings}
              explanations={analysis.explanations}
            />
          )}

          {activeTab === 'ml' && (
            <MlAssessmentCard
              mlAssessment={analysis.ml_assessment}
              mlExplanation={analysis.ml_explanation}
            />
          )}

          {activeTab === 'reputation' && (
            <ReputationCard reputation={analysis.reputation} />
          )}

          {activeTab === 'recommendations' && (
            <div className="overview-stack">
              <RiskAssessmentCard
                riskAssessment={analysis.risk_assessment}
                mode="breakdown"
              />
              <RecommendationsPanel
                recommendations={analysis.recommendations}
                disclaimer={analysis.disclaimer}
              />
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
