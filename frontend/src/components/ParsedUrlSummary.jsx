import { Globe } from 'lucide-react';

export default function ParsedUrlSummary({ parsedUrl }) {
  if (!parsedUrl) {
    return null;
  }

  const rows = [
    { label: 'Submitted URL', value: parsedUrl.original_url, mono: true },
    { label: 'Normalized URL', value: parsedUrl.normalized_url, mono: true },
    { label: 'Scheme', value: parsedUrl.scheme.toUpperCase(), mono: true },
    {
      label: 'Hostname',
      value: parsedUrl.has_trailing_dot
        ? `${parsedUrl.hostname} (normalized from trailing dot)`
        : parsedUrl.hostname,
      mono: true,
    },
    {
      label: 'Registered Domain',
      value: parsedUrl.registered_domain || 'None (IP or local host)',
      mono: Boolean(parsedUrl.registered_domain),
    },
    { label: 'Subdomain', value: parsedUrl.subdomain || 'None', mono: Boolean(parsedUrl.subdomain) },
    { label: 'Public Suffix', value: parsedUrl.public_suffix || 'None', mono: Boolean(parsedUrl.public_suffix) },
    { label: 'Port', value: parsedUrl.port ? String(parsedUrl.port) : 'Default', mono: true },
    { label: 'Path', value: parsedUrl.path, mono: true },
    {
      label: 'Query Parameter Names',
      value:
        parsedUrl.query_parameter_names && parsedUrl.query_parameter_names.length > 0
          ? parsedUrl.query_parameter_names.join(', ')
          : 'None',
      mono: Boolean(parsedUrl.query_parameter_names?.length),
    },
    {
      label: 'Fragment',
      value: parsedUrl.fragment ? `#${parsedUrl.fragment}` : 'None',
      mono: Boolean(parsedUrl.fragment),
    },
    { label: 'URL Length', value: `${parsedUrl.url_length} chars`, mono: true },
    {
      label: 'IP Literal / Credentials',
      value: `IP: ${parsedUrl.is_ip_address ? `Yes (IPv${parsedUrl.ip_version || '?'})` : 'No'} | Embedded credentials: ${parsedUrl.has_credentials ? 'Yes' : 'No'}`,
      mono: false,
    },
  ];

  return (
    <section className="panel-card" aria-labelledby="parsed-url-heading">
      <div className="panel-header-row">
        <div>
          <span className="section-eyebrow">STATIC URL DECOMPOSITION</span>
          <h2 id="parsed-url-heading" className="panel-title">
            Parsed URL Structure
          </h2>
        </div>
        <Globe size={18} className="panel-icon" aria-hidden="true" />
      </div>

      <dl className="kv-grid">
        {rows.map((row) => (
          <div key={row.label} className="kv-item">
            <dt className="kv-label">{row.label}</dt>
            <dd className={`kv-value ${row.mono ? 'mono-wrap' : ''}`}>{row.value}</dd>
          </div>
        ))}
      </dl>
    </section>
  );
}
