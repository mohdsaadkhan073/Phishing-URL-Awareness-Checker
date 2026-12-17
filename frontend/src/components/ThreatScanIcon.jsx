export default function ThreatScanIcon({ size = 20, className = '' }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <path
        d="M16 4.5L25.2 8.3V15.3C25.2 21.1 21.25 25.7 16 27.6C10.75 25.7 6.8 21.1 6.8 15.3V8.3L16 4.5Z"
        stroke="currentColor"
        strokeWidth="2.2"
        strokeLinejoin="round"
      />
      <path
        d="M10 15.5H22"
        stroke="currentColor"
        strokeWidth="2.2"
        strokeLinecap="round"
      />
      <circle cx="16" cy="15.5" r="2.4" fill="currentColor" />
    </svg>
  );
}
