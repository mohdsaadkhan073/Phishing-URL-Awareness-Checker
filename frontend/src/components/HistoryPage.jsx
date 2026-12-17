import { useCallback, useEffect, useState } from 'react';
import {
  ArrowDownUp,
  ChevronLeft,
  ChevronRight,
  Clock,
  Cpu,
  Database,
  ExternalLink,
  History,
  Loader2,
  RefreshCw,
  Search,
  Trash2,
  X,
} from 'lucide-react';
import {
  clearAllHistory,
  deleteHistoryRecord,
  fetchHistory,
  fetchHistoryRecord,
} from '../services/api';
import {
  formatCacheLabel,
  formatMlShortLabel,
  formatReputationShortLabel,
  formatRiskPredictionLabel,
  formatUtcTimestamp,
} from '../utils/statusLabels';
import { getRiskTokenKey } from '../utils/urlValidation';
import InfoModal from './InfoModal';
import NotificationBanner from './NotificationBanner';

const PAGE_SIZE = 10;

export default function HistoryPage({ onOpenAnalysis }) {
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [sortOrder, setSortOrder] = useState('desc');
  const [searchInput, setSearchInput] = useState('');
  const [appliedQuery, setAppliedQuery] = useState('');
  const [isLoading, setIsLoading] = useState(true);
  const [openingId, setOpeningId] = useState(null);
  const [deletingId, setDeletingId] = useState(null);
  const [isClearingAll, setIsClearingAll] = useState(false);
  const [confirmClearOpen, setConfirmClearOpen] = useState(false);
  const [notice, setNotice] = useState(null);

  const loadHistory = useCallback(
    async ({ q = appliedQuery, nextOffset = offset, sort = sortOrder, signal } = {}) => {
      setIsLoading(true);
      try {
        const res = await fetchHistory({
          q,
          limit: PAGE_SIZE,
          offset: nextOffset,
          sort,
          signal,
        });
        setItems(res.items);
        setTotal(res.total);
        setNotice(null);
      } catch (err) {
        if (err && err.name === 'AbortError') {
          return;
        }
        setNotice({
          type: 'error',
          title: err?.code === 'CONFIG_ERROR' ? 'API Configuration Required' : 'History Unavailable',
          message: err?.message || 'Unable to load stored analysis history from the backend.',
        });
      } finally {
        setIsLoading(false);
      }
    },
    [appliedQuery, offset, sortOrder]
  );

  useEffect(() => {
    const controller = new AbortController();
    fetchHistory({
      q: appliedQuery,
      limit: PAGE_SIZE,
      offset,
      sort: sortOrder,
      signal: controller.signal,
    })
      .then((res) => {
        setItems(res.items);
        setTotal(res.total);
        setNotice(null);
      })
      .catch((err) => {
        if (err && err.name === 'AbortError') {
          return;
        }
        setNotice({
          type: 'error',
          title: err?.code === 'CONFIG_ERROR' ? 'API Configuration Required' : 'History Unavailable',
          message: err?.message || 'Unable to load stored analysis history from the backend.',
        });
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setIsLoading(false);
        }
      });

    return () => controller.abort();
  }, [appliedQuery, offset, sortOrder]);

  function handleSearchSubmit(event) {
    event.preventDefault();
    setIsLoading(true);
    setOffset(0);
    setAppliedQuery(searchInput.trim());
  }

  function handleClearSearch() {
    setIsLoading(true);
    setSearchInput('');
    setOffset(0);
    setAppliedQuery('');
  }

  function handleToggleSort() {
    setIsLoading(true);
    setOffset(0);
    setSortOrder((prev) => (prev === 'desc' ? 'asc' : 'desc'));
  }

  async function handleOpenRecord(recordId) {
    setOpeningId(recordId);
    try {
      const detail = await fetchHistoryRecord(recordId);
      onOpenAnalysis(detail.analysis);
    } catch (err) {
      setNotice({
        type: 'error',
        title: 'Unable to Open Record',
        message: err?.message || 'Failed to load full analysis details for this record.',
      });
    } finally {
      setOpeningId(null);
    }
  }

  async function handleDeleteRecord(recordId) {
    setDeletingId(recordId);
    try {
      await deleteHistoryRecord(recordId);
      const nextOffset = items.length === 1 && offset >= PAGE_SIZE ? offset - PAGE_SIZE : offset;
      setOffset(nextOffset);
      await loadHistory({ q: appliedQuery, nextOffset, sort: sortOrder });
    } catch (err) {
      setNotice({
        type: 'error',
        title: 'Delete Failed',
        message: err?.message || 'Unable to delete the history record.',
      });
    } finally {
      setDeletingId(null);
    }
  }

  async function handleConfirmClearAll() {
    setIsClearingAll(true);
    try {
      await clearAllHistory();
      setConfirmClearOpen(false);
      setOffset(0);
      setItems([]);
      setTotal(0);
      setNotice({
        type: 'info',
        title: 'History Cleared',
        message: 'All stored URL analysis records were deleted from SQLite.',
      });
    } catch (err) {
      setConfirmClearOpen(false);
      setNotice({
        type: 'error',
        title: 'Clear History Failed',
        message: err?.message || 'Unable to clear stored analysis history.',
      });
    } finally {
      setIsClearingAll(false);
    }
  }

  const startIdx = total === 0 ? 0 : offset + 1;
  const endIdx = Math.min(total, offset + items.length);

  return (
    <section className="history-page" aria-labelledby="history-page-heading">
      <div className="panel-card history-toolbar-card">
        <div className="panel-header-row">
          <div>
            <span className="section-eyebrow">PERSISTENT SQLITE LOG</span>
            <h1 id="history-page-heading" className="history-title">
              Analysis History
            </h1>
          </div>

          <div className="history-header-actions">
            <button
              type="button"
              className="btn btn-secondary btn-compact"
              onClick={handleToggleSort}
              disabled={isLoading}
            >
              <ArrowDownUp size={15} aria-hidden="true" />
              <span>{sortOrder === 'desc' ? 'Newest First' : 'Oldest First'}</span>
            </button>
            <button
              type="button"
              className="btn btn-secondary btn-compact"
              onClick={() => loadHistory()}
              disabled={isLoading}
            >
              <RefreshCw size={15} className={isLoading ? 'spin' : ''} aria-hidden="true" />
              <span>Refresh</span>
            </button>
            <button
              type="button"
              className="btn btn-danger btn-compact"
              onClick={() => setConfirmClearOpen(true)}
              disabled={isLoading || total === 0}
            >
              <Trash2 size={15} aria-hidden="true" />
              <span>Clear History</span>
            </button>
          </div>
        </div>

        <form className="history-search-form" onSubmit={handleSearchSubmit}>
          <div className="history-search-input-wrap">
            <Search size={16} className="history-search-icon" aria-hidden="true" />
            <input
              type="text"
              className="url-input history-search-input"
              placeholder="Search stored URLs or domains (e.g., example.com)"
              aria-label="Search history by URL or domain"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
            />
            {searchInput && (
              <button
                type="button"
                className="icon-btn history-search-clear"
                onClick={handleClearSearch}
                aria-label="Clear search"
              >
                <X size={14} aria-hidden="true" />
              </button>
            )}
          </div>
          <button type="submit" className="btn btn-primary btn-compact" disabled={isLoading}>
            Search
          </button>
        </form>

        <div className="history-meta-bar">
          <span className="muted-note">
            {total === 0
              ? 'No matching history records stored.'
              : `Showing ${startIdx}–${endIdx} of ${total} stored record(s)`}
          </span>
          {appliedQuery && (
            <span className="rule-id-pill">Filter: &ldquo;{appliedQuery}&rdquo;</span>
          )}
        </div>
      </div>

      <NotificationBanner notification={notice} onDismiss={() => setNotice(null)} />

      {isLoading && (
        <section className="panel-card loading-panel" aria-live="polite">
          <Loader2 size={20} className="tone-lime spin" aria-hidden="true" />
          <div>
            <h2 className="panel-title">Loading Analysis History...</h2>
            <p className="muted-note">Querying SQLite backend history records.</p>
          </div>
        </section>
      )}

      {!isLoading && items.length === 0 && (
        <section className="panel-card history-empty-card">
          <History size={22} className="tone-lime" aria-hidden="true" />
          <div>
            <h2 className="panel-title">
              {appliedQuery ? 'No Matching History Found' : 'No Analyses Recorded Yet'}
            </h2>
            <p className="muted-note">
              {appliedQuery
                ? 'Try another domain or path search term, or clear the active filter.'
                : 'Inspect a URL from the Inspector tab to record its sanitized analysis history in SQLite.'}
            </p>
          </div>
        </section>
      )}

      {!isLoading && items.length > 0 && (
        <ul className="history-list">
          {items.map((item) => {
            const tone = getRiskTokenKey(item.risk_level);
            const isOpening = openingId === item.record_id;
            const isDeleting = deletingId === item.record_id;
            return (
              <li key={item.record_id} className={`panel-card history-item risk-card--${tone}`}>
                <div className="history-item-top">
                  <div className="history-url-block">
                    <span className="history-safe-url mono-wrap">{item.safe_url}</span>
                    <span className="history-timestamp">
                      {formatUtcTimestamp(item.created_at_utc)}
                    </span>
                  </div>

                  <div className="history-badges">
                    <span className={`risk-badge risk-badge--${tone}`}>
                      <span>
                        {formatRiskPredictionLabel(item.risk_level)} ({item.risk_score}/100)
                      </span>
                    </span>
                    <span
                      className={`cache-pill ${item.cache_status === 'hit' ? 'cache-pill--hit' : 'cache-pill--miss'}`}
                    >
                      {item.cache_status === 'hit' ? (
                        <Clock size={12} aria-hidden="true" />
                      ) : (
                        <Database size={12} aria-hidden="true" />
                      )}
                      <span>{formatCacheLabel(item.cache_status)}</span>
                    </span>
                  </div>
                </div>

                <div className="history-item-meta">
                  <span>
                    <strong className="finding-label">Category:</strong> {item.category_label}
                  </span>
                  <span>
                    <strong className="finding-label">Findings:</strong> {item.total_findings}
                  </span>
                  <span>
                    <Cpu size={13} aria-hidden="true" />{' '}
                    <strong className="finding-label">ML:</strong>{' '}
                    {formatMlShortLabel(item.ml_status, item.ml_prediction)}
                  </span>
                  <span>
                    <strong className="finding-label">Reputation:</strong>{' '}
                    {formatReputationShortLabel(item.reputation_status)}
                  </span>
                </div>

                <div className="history-item-actions">
                  <button
                    type="button"
                    className="btn btn-primary btn-compact"
                    onClick={() => handleOpenRecord(item.record_id)}
                    disabled={isOpening || isDeleting}
                  >
                    {isOpening ? (
                      <>
                        <Loader2 size={14} className="spin" aria-hidden="true" />
                        <span>Opening...</span>
                      </>
                    ) : (
                      <>
                        <ExternalLink size={14} aria-hidden="true" />
                        <span>Open Report</span>
                      </>
                    )}
                  </button>

                  <button
                    type="button"
                    className="btn btn-secondary btn-compact"
                    onClick={() => handleDeleteRecord(item.record_id)}
                    disabled={isOpening || isDeleting}
                    aria-label={`Delete history record for ${item.safe_url}`}
                  >
                    <Trash2 size={14} aria-hidden="true" />
                    <span>{isDeleting ? 'Deleting...' : 'Delete'}</span>
                  </button>
                </div>
              </li>
            );
          })}
        </ul>
      )}

      {total > PAGE_SIZE && (
        <div className="history-pagination">
          <button
            type="button"
            className="btn btn-secondary btn-compact"
            onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
            disabled={isLoading || offset === 0}
          >
            <ChevronLeft size={15} aria-hidden="true" />
            <span>Previous</span>
          </button>
          <span className="muted-note">
            Page {Math.floor(offset / PAGE_SIZE) + 1} of {Math.ceil(total / PAGE_SIZE)}
          </span>
          <button
            type="button"
            className="btn btn-secondary btn-compact"
            onClick={() => setOffset(offset + PAGE_SIZE)}
            disabled={isLoading || offset + PAGE_SIZE >= total}
          >
            <span>Next</span>
            <ChevronRight size={15} aria-hidden="true" />
          </button>
        </div>
      )}

      <InfoModal
        isOpen={confirmClearOpen}
        title="Clear All Analysis History?"
        subtitle="This permanently deletes all saved URL history records from SQLite"
        onClose={() => !isClearingAll && setConfirmClearOpen(false)}
      >
        <div className="modal-copy">
          <p>
            Are you sure you want to permanently remove all {total} saved history record(s)? This
            action cannot be undone.
          </p>
          <div className="confirm-actions-row">
            <button
              type="button"
              className="btn btn-secondary btn-compact"
              onClick={() => setConfirmClearOpen(false)}
              disabled={isClearingAll}
            >
              Cancel
            </button>
            <button
              type="button"
              className="btn btn-danger btn-compact"
              onClick={handleConfirmClearAll}
              disabled={isClearingAll}
            >
              <Trash2 size={14} aria-hidden="true" />
              <span>{isClearingAll ? 'Clearing...' : 'Confirm Clear All'}</span>
            </button>
          </div>
        </div>
      </InfoModal>
    </section>
  );
}
