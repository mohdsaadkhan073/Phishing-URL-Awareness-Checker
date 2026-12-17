/**
 * Lightweight client-side input validation matching backend constraints.
 *
 * Never mutates or prepends schemes to the user's submitted URL, and never
 * performs network requests or URL previews.
 */

export const MAX_URL_LENGTH = 2048;

const SCHEME_PREFIX_RE = /^([A-Za-z][A-Za-z0-9+.-]*):/;
const DISALLOWED_FORMAT_CHARS = new Set([
  '\u061c',
  '\u200b',
  '\u200c',
  '\u200d',
  '\u200e',
  '\u200f',
  '\u202a',
  '\u202b',
  '\u202c',
  '\u202d',
  '\u202e',
  '\u2060',
  '\u2066',
  '\u2067',
  '\u2068',
  '\u2069',
  '\ufeff',
]);

export function validateUrlInput(rawValue) {
  if (typeof rawValue !== 'string' || !rawValue.trim()) {
    return 'Enter an HTTP or HTTPS URL to inspect.';
  }

  if (rawValue.length > MAX_URL_LENGTH) {
    return `URL exceeds the maximum supported length of ${MAX_URL_LENGTH} characters.`;
  }

  for (let i = 0; i < rawValue.length; i += 1) {
    const ch = rawValue[i];
    const code = rawValue.charCodeAt(i);
    if (code < 32 || code === 127) {
      return 'URL must not contain control characters.';
    }
    if (DISALLOWED_FORMAT_CHARS.has(ch)) {
      return 'URL must not contain invisible or bidirectional formatting characters.';
    }
    if (/\s/.test(ch)) {
      return 'URL must not contain unencoded spaces or line breaks.';
    }
  }

  const schemeMatch = SCHEME_PREFIX_RE.exec(rawValue);
  if (!schemeMatch) {
    return 'Include an explicit http:// or https:// scheme (for example, https://example.com).';
  }

  const scheme = schemeMatch[1].toLowerCase();
  if (scheme !== 'http' && scheme !== 'https') {
    return `Unsupported scheme "${scheme}:". Only http:// and https:// URLs are inspected.`;
  }

  const remainder = rawValue.slice(schemeMatch[0].length);
  if (!remainder.startsWith('//') || remainder.length <= 2) {
    return 'Enter a complete URL with a valid hostname after http:// or https://.';
  }

  return null;
}

export function getRiskTokenKey(riskLevel) {
  switch (riskLevel) {
    case 'Low':
      return 'low';
    case 'Moderate':
      return 'moderate';
    case 'High':
      return 'high';
    case 'Very High':
      return 'very-high';
    default:
      return 'info';
  }
}
