import { useId } from 'react';
import { Info } from 'lucide-react';

export default function TooltipHint({
  text,
  label = 'More information',
  position = 'top',
}) {
  const tooltipId = useId();

  if (!text) {
    return null;
  }

  return (
    <span className={`tooltip-anchor tooltip-pos--${position}`}>
      <button
        type="button"
        className="tooltip-trigger"
        aria-label={label}
        aria-describedby={tooltipId}
      >
        <Info size={15} aria-hidden="true" />
      </button>
      <span id={tooltipId} role="tooltip" className="hover-tooltip">
        {text}
      </span>
    </span>
  );
}
