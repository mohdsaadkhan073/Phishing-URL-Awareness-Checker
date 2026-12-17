import { useCallback, useEffect, useRef, useState } from 'react';
import { X } from 'lucide-react';
import ThreatScanIcon from './ThreatScanIcon';

const FOCUSABLE_SELECTOR =
  'a[href], button:not([disabled]), textarea:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])';

const CLOSE_ANIMATION_MS = 210;

export default function InfoModal({ isOpen, title, subtitle, onClose, children }) {
  const [rendered, setRendered] = useState(isOpen);
  const [isClosing, setIsClosing] = useState(false);

  const dialogRef = useRef(null);
  const closeButtonRef = useRef(null);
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
      const openFrame = window.requestAnimationFrame(() => {
        isClosingRef.current = false;
        renderedRef.current = true;
        setIsClosing(false);
        setRendered(true);
      });
      return () => window.cancelAnimationFrame(openFrame);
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

  if (!rendered) {
    return null;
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
        className={`modal-panel ${isClosing ? 'modal-panel--pop-out' : 'modal-panel--pop-in'}`}
        role="dialog"
        aria-modal="true"
        aria-labelledby="modal-heading"
      >
        <div className="modal-header">
          <div className="modal-title-group">
            <span className="modal-brand-badge" aria-hidden="true">
              <ThreatScanIcon size={18} />
            </span>
            <div>
              <h2 id="modal-heading" className="modal-title">
                {title}
              </h2>
              {subtitle && <p className="modal-subtitle">{subtitle}</p>}
            </div>
          </div>
          <button
            ref={closeButtonRef}
            type="button"
            className="icon-btn modal-close"
            onClick={() => startClose(true)}
            aria-label="Close dialog"
          >
            <X size={18} aria-hidden="true" />
          </button>
        </div>
        <div className="modal-body">{children}</div>
      </div>
    </div>
  );
}
