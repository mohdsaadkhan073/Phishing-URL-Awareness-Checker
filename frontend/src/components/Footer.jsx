import ThreatScanIcon from './ThreatScanIcon';

export default function Footer({ onOpenMethodology, onOpenPrivacy }) {
  return (
    <footer className="site-footer">
      <div className="container footer-inner">
        <div className="footer-left">
          <span className="footer-brand-wrap">
            <ThreatScanIcon size={16} className="footer-brand-icon" />
            <strong className="footer-brand">ThreatScan</strong>
          </span>
          <span className="footer-copy">
            Static URL awareness tool. Does not open submitted websites or guarantee detection.
          </span>
        </div>
        <div className="footer-links">
          <button type="button" className="footer-link-btn" onClick={onOpenMethodology}>
            Detection methodology
          </button>
          <button type="button" className="footer-link-btn" onClick={onOpenPrivacy}>
            Privacy &amp; limitations
          </button>
        </div>
      </div>
    </footer>
  );
}
