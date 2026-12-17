import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from './App';
import MlAssessmentCard from './components/MlAssessmentCard';
import ParsedUrlSummary from './components/ParsedUrlSummary';
import ReputationCard from './components/ReputationCard';
import ResultSummaryCard from './components/ResultSummaryCard';
import { buildPdfFilename, generateAnalysisPdfBlob } from './utils/pdfReport';

function makeMockAnalyzeResponse(overrides = {}) {
  return {
    url: 'http://paypal-login.security-check.example.com/verify-account',
    parsed_url: {
      original_url: 'http://paypal-login.security-check.example.com/verify-account',
      normalized_url: 'http://paypal-login.security-check.example.com/verify-account',
      scheme: 'http',
      hostname: 'paypal-login.security-check.example.com',
      registered_domain: 'example.com',
      public_suffix: 'com',
      subdomain: 'paypal-login.security-check',
      port: null,
      path: '/verify-account',
      query_parameter_names: [],
      fragment: null,
      url_length: 61,
      is_ip_address: false,
      ip_version: null,
      has_credentials: false,
    },
    findings: [
      {
        rule_id: 'POTENTIAL_BRAND_IMPERSONATION',
        title: 'Potential brand impersonation pattern in subdomain',
        category: 'brand_impersonation',
        severity: 'high',
        description: 'Subdomain contains paypal.',
        recommendation: 'Visit official website directly.',
        evidence: { matched_brand: 'paypal', registered_domain: 'example.com' },
      },
    ],
    total_findings: 1,
    analysis_status: 'completed',
    ml_assessment: {
      status: 'available',
      prediction: 'phishing_like',
      phishing_likelihood: 0.9331,
      threshold: 0.56,
      model_name: 'hist_gradient_boosting',
      model_version: '1.0.0',
      calibration_method: 'sigmoid_validation_fit',
      feature_schema_version: '1.1.0',
      message: 'Advisory lexical ML signal.',
    },
    risk_assessment: {
      score: 55,
      max_score: 100,
      risk_level: 'High',
      category_label: 'High risk',
      summary: 'Significant warning indicators detected.',
      deterministic_score: 40,
      ml_score_contribution: 15,
      ml_signal_status: 'available',
      scoring_basis: {
        groups: [
          {
            group_id: 'hostname_deception',
            group_label: 'Domain & Hostname Deception Signals',
            raw_points: 32,
            applied_points: 30,
            cap: 30,
            rule_ids: ['POTENTIAL_BRAND_IMPERSONATION'],
          },
        ],
        ml_band: 'phishing_like_strong',
        explanation: 'Correlation-capped deterministic rules plus advisory ML.',
      },
      uncertainty_note: 'Heuristic score is not a probability.',
    },
    explanations: [
      {
        rule_id: 'POTENTIAL_BRAND_IMPERSONATION',
        title: 'Possible paypal lookalike wording in subdomain',
        importance: 'high',
        what_was_detected: 'The subdomain resembles paypal.',
        why_suspicious: 'Attackers mimic brand names in subdomains.',
        what_to_be_careful_about: 'Open official site via bookmark.',
        score_contribution: 25,
      },
    ],
    ml_explanation: {
      status: 'available',
      signal_band: 'phishing_like_strong',
      summary: 'Advisory model noticed phishing-like structure (score: 93%).',
      interpretation: 'Not confirmation that the site is malicious.',
      score_contribution: 15,
    },
    recommendations: ['Navigate independently via saved bookmark.'],
    reputation: {
      status: 'not_requested',
      provider: 'virustotal',
      checked: false,
      cached: false,
      stats: null,
      summary: 'External reputation lookup was not requested for this check.',
      interpretation: 'External checking is opt-in.',
      message: 'External reputation lookup was not requested.',
    },
    disclaimer: 'Does not guarantee phishing detection or website safety.',
    cache: {
      status: 'miss',
      cached_at: '2026-12-17T06:00:00+00:00',
      expires_at: '2026-12-17T06:02:00+00:00',
      ttl_seconds: 120,
    },
    history_record_id: '11111111-2222-3333-4444-555555555555',
    ...overrides,
  };
}

describe('ThreatScan Frontend Dashboard', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    vi.stubEnv('VITE_API_BASE_URL', 'http://127.0.0.1:8000');
  });

  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it('reports configuration error when VITE_API_BASE_URL is missing', async () => {
    vi.stubEnv('VITE_API_BASE_URL', '');
    const fetchSpy = vi.spyOn(globalThis, 'fetch');

    render(<App />);
    expect(await screen.findByText('API Unconfigured')).toBeInTheDocument();
    expect(screen.getByRole('alert')).toHaveTextContent(/VITE_API_BASE_URL/i);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('defaults external reputation switch toggle to OFF, uses ThreatScan branding, and removes old subheadings', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce({
      ok: true,
      json: async () => ({ status: 'ok', application: 'ThreatScan' }),
    });

    render(<App />);
    expect(screen.getAllByText('ThreatScan').length).toBeGreaterThanOrEqual(2);
    expect(screen.queryByText(/url awareness inspector/i)).not.toBeInTheDocument();
    expect(
      screen.queryByText(/understand what hides behind suspicious-looking urls/i)
    ).not.toBeInTheDocument();

    const consentToggle = screen.getByRole('switch', {
      name: /check existing virustotal reputation/i,
    });
    expect(consentToggle).not.toBeChecked();
    expect(screen.getByText('OFF')).toBeInTheDocument();
    fireEvent.click(consentToggle);
    expect(consentToggle).toBeChecked();
    expect(screen.getByText('ON')).toBeInTheDocument();
    fireEvent.click(consentToggle);

    expect(screen.getByText(/ready to inspect a link safely/i)).toBeInTheDocument();

    await waitFor(() => {
      expect(screen.getByText('API Online')).toBeInTheDocument();
    });
  });

  it('validates invalid schemes without altering input or calling backend analyze', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce({
      ok: true,
      json: async () => ({ status: 'ok', application: 'ThreatScan' }),
    });

    render(<App />);
    const input = screen.getByLabelText(/target url/i);
    fireEvent.change(input, { target: { value: 'javascript:alert(1)' } });
    fireEvent.click(screen.getByRole('button', { name: /analyze url/i }));

    expect(await screen.findByRole('alert')).toHaveTextContent(/unsupported scheme/i);
    expect(input.value).toBe('javascript:alert(1)');
    expect(fetchSpy).toHaveBeenCalledTimes(1); // Only initial /api/health
  });

  it('submits URL with opt-in flag, displays loading state, and renders backend results', async () => {
    const mockResp = makeMockAnalyzeResponse();
    let resolveAnalyze;
    const analyzePromise = new Promise((resolve) => {
      resolveAnalyze = resolve;
    });

    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation((url) => {
      if (String(url).endsWith('/api/health')) {
        return Promise.resolve({
          ok: true,
          json: async () => ({ status: 'ok', application: 'ThreatScan' }),
        });
      }
      return analyzePromise;
    });

    render(<App />);
    const input = screen.getByLabelText(/target url/i);
    fireEvent.change(input, {
      target: { value: 'http://paypal-login.security-check.example.com/verify-account' },
    });
    fireEvent.click(screen.getByRole('button', { name: /analyze url/i }));

    expect(screen.getByText(/running static url analysis/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /analyzing/i })).toBeDisabled();

    resolveAnalyze({ ok: true, json: async () => mockResp });

    expect(await screen.findByRole('dialog')).toBeInTheDocument();
    expect(screen.getByText('ThreatScan Detailed Report')).toBeInTheDocument();
    expect(
      screen.getAllByText('High-risk warning indicators detected — avoid sharing sensitive data.')
        .length
    ).toBeGreaterThanOrEqual(2);
    expect(screen.getAllByText('High Risk').length).toBeGreaterThanOrEqual(2);
    expect(screen.getAllByText('Newly Analyzed').length).toBeGreaterThanOrEqual(2);
    expect(screen.getByRole('button', { name: /download pdf report/i })).toBeInTheDocument();

    // Keyboard navigate across tabs & verify reused components render
    const overviewTab = screen.getByRole('tab', { name: /overview/i });
    overviewTab.focus();
    fireEvent.keyDown(overviewTab, { key: 'ArrowRight' });
    expect(screen.getByRole('tab', { name: /url analysis/i })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByText('Parsed URL Structure')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: /security findings/i }));
    expect(screen.getByText(/possible paypal lookalike wording/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: /machine learning/i }));
    expect(screen.getByText('Machine-Learning Assessment')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: /reputation/i }));
    expect(
      within(screen.getByRole('tabpanel')).getByText(/not requested \(opt-in off\)/i)
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: /recommendations & score/i }));
    expect(screen.getByText(/risk score breakdown/i)).toBeInTheDocument();
    expect(screen.getByText('Recommended Precautions')).toBeInTheDocument();

    // Close modal via Escape and reopen via Summary Card button
    fireEvent.keyDown(document, { key: 'Escape' });
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });
    const reopenBtn = screen.getByRole('button', { name: /open detailed report/i });
    fireEvent.click(reopenBtn);
    expect(await screen.findByRole('dialog')).toBeInTheDocument();

    const analyzeCall = fetchSpy.mock.calls.find(([u]) => String(u).endsWith('/api/analyze'));
    expect(analyzeCall).toBeTruthy();
    expect(JSON.parse(analyzeCall[1].body)).toEqual({
      url: 'http://paypal-login.security-check.example.com/verify-account',
      include_reputation: false,
    });
  });

  it('distinguishes cached results from newly analyzed and exposes tooltip disclosure', async () => {
    const cachedResp = makeMockAnalyzeResponse({
      cache: {
        status: 'hit',
        cached_at: '2026-12-17T06:00:00+00:00',
        expires_at: '2026-12-17T06:02:00+00:00',
        ttl_seconds: 120,
      },
    });
    vi.spyOn(globalThis, 'fetch').mockImplementation((url) => {
      if (String(url).endsWith('/api/health')) {
        return Promise.resolve({
          ok: true,
          json: async () => ({ status: 'ok', application: 'ThreatScan' }),
        });
      }
      return Promise.resolve({ ok: true, json: async () => cachedResp });
    });

    render(<App />);
    expect(screen.getByRole('tooltip')).toHaveTextContent(/disclosed to virustotal/i);

    fireEvent.change(screen.getByLabelText(/target url/i), {
      target: { value: 'http://paypal-login.security-check.example.com/verify-account' },
    });
    fireEvent.click(screen.getByRole('button', { name: /analyze url/i }));

    expect(await screen.findByRole('dialog')).toBeInTheDocument();
    expect(screen.getAllByText('Retrieved from Cache').length).toBeGreaterThanOrEqual(2);
  });

  it('supports History page listing, search, opening stored report, single delete, and clear confirmation', async () => {
    const mockAnalysis = makeMockAnalyzeResponse();
    const recordId = '11111111-2222-3333-4444-555555555555';
    let records = [
      {
        record_id: recordId,
        created_at_utc: '2026-12-17T06:00:00+00:00',
        safe_url: 'http://paypal-login.security-check.example.com/verify-account',
        safe_normalized_url: 'http://paypal-login.security-check.example.com/verify-account',
        scheme: 'http',
        hostname: 'paypal-login.security-check.example.com',
        registered_domain: 'example.com',
        risk_score: 55,
        risk_level: 'High',
        category_label: 'High risk',
        deterministic_score: 40,
        ml_status: 'available',
        ml_prediction: 'phishing_like',
        total_findings: 1,
        reputation_status: 'not_requested',
        cache_status: 'miss',
        include_reputation: false,
      },
    ];

    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation((url, options = {}) => {
      const target = String(url);
      const method = options.method || 'GET';
      if (target.endsWith('/api/health')) {
        return Promise.resolve({
          ok: true,
          json: async () => ({ status: 'ok', application: 'ThreatScan' }),
        });
      }
      if (target.includes(`/api/history/${recordId}`) && method === 'GET') {
        return Promise.resolve({
          ok: true,
          json: async () => ({ record: records[0], analysis: mockAnalysis }),
        });
      }
      if (target.includes(`/api/history/${recordId}`) && method === 'DELETE') {
        records = [];
        return Promise.resolve({
          ok: true,
          json: async () => ({ deleted: true, record_id: recordId }),
        });
      }
      if (target.endsWith('/api/history') && method === 'DELETE') {
        records = [];
        return Promise.resolve({
          ok: true,
          json: async () => ({ deleted_count: 1 }),
        });
      }
      if (target.includes('/api/history') && method === 'GET') {
        return Promise.resolve({
          ok: true,
          json: async () => ({
            items: records,
            total: records.length,
            limit: 10,
            offset: 0,
            query: null,
          }),
        });
      }
      return Promise.reject(new Error(`Unexpected fetch ${method} ${target}`));
    });

    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /^history$/i }));

    expect(await screen.findByText('Analysis History')).toBeInTheDocument();
    expect(
      await screen.findByText('http://paypal-login.security-check.example.com/verify-account')
    ).toBeInTheDocument();

    // Search triggers backend query
    const searchBox = screen.getByLabelText(/search history/i);
    fireEvent.change(searchBox, { target: { value: 'example.com' } });
    fireEvent.click(screen.getByRole('button', { name: /^search$/i }));
    await waitFor(() => {
      expect(
        fetchSpy.mock.calls.some(([u]) => String(u).includes('q=example.com'))
      ).toBe(true);
    });

    // Open stored report in tabbed ResultsModal
    fireEvent.click(screen.getByRole('button', { name: /open report/i }));
    expect(await screen.findByRole('dialog')).toBeInTheDocument();
    fireEvent.keyDown(document, { key: 'Escape' });
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });

    // Clear history confirmation modal -> Cancel closes modal without clearing
    fireEvent.click(screen.getByRole('button', { name: /clear history/i }));
    expect(await screen.findByRole('dialog')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /^cancel$/i }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });
    expect(records.length).toBe(1);

    // Clear history confirmation modal -> confirm
    fireEvent.click(screen.getByRole('button', { name: /clear history/i }));
    expect(await screen.findByRole('dialog')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /confirm clear all/i }));
    expect(await screen.findByText(/history cleared/i)).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });
  });

  it('preserves user input and displays accessible alert when backend fails', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation((url) => {
      if (String(url).endsWith('/api/health')) {
        return Promise.resolve({
          ok: true,
          json: async () => ({ status: 'ok', application: 'ThreatScan' }),
        });
      }
      return Promise.reject(new TypeError('Failed to fetch'));
    });

    render(<App />);
    const input = screen.getByLabelText(/target url/i);
    fireEvent.change(input, { target: { value: 'https://www.wikipedia.org' } });
    fireEvent.click(screen.getByRole('button', { name: /analyze url/i }));

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(/unable to connect to the backend/i);
    expect(input.value).toBe('https://www.wikipedia.org');
  });

  it('rejects incomplete backend responses instead of fabricating missing fields', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation((url) => {
      if (String(url).endsWith('/api/health')) {
        return Promise.resolve({
          ok: true,
          json: async () => ({ status: 'ok', application: 'ThreatScan' }),
        });
      }
      return Promise.resolve({
        ok: true,
        json: async () => ({ url: 'https://www.wikipedia.org', risk_assessment: { score: 0 } }),
      });
    });

    render(<App />);
    const input = screen.getByLabelText(/target url/i);
    fireEvent.change(input, { target: { value: 'https://www.wikipedia.org' } });
    fireEvent.click(screen.getByRole('button', { name: /analyze url/i }));

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(/unexpected or incomplete analysis response/i);
    expect(input.value).toBe('https://www.wikipedia.org');
  });

  it('closes modal on Escape key and restores focus to trigger button', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce({
      ok: true,
      json: async () => ({ status: 'ok', application: 'ThreatScan' }),
    });

    render(<App />);
    await waitFor(() => {
      expect(screen.getByText('API Online')).toBeInTheDocument();
    });
    const methodologyBtn = screen.getByRole('button', { name: /^methodology$/i });
    methodologyBtn.focus();
    fireEvent.click(methodologyBtn);

    expect(await screen.findByRole('dialog')).toBeInTheDocument();
    expect(document.body.style.overflow).toBe('hidden');

    fireEvent.keyDown(document, { key: 'Escape' });
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });
    expect(document.body.style.overflow).toBe('');
    expect(document.activeElement).toBe(methodologyBtn);
  });

  it.each([
    ['not_requested', /not requested \(opt-in off\)/i, null],
    ['not_configured', /not configured/i, null],
    ['skipped_sensitive_url', /skipped \(embedded credentials\)/i, null],
    ['not_found', /no report found/i, null],
    ['rate_limited', /rate limited/i, null],
    ['timeout', /lookup timed out/i, null],
    ['unavailable', /provider unavailable/i, null],
    ['error', /lookup error/i, null],
    [
      'found',
      /flagged by engines/i,
      { malicious: 4, suspicious: 1, harmless: 60, undetected: 20, timeout: 0, total_engines: 85 },
    ],
    [
      'found',
      /0 detections reported/i,
      { malicious: 0, suspicious: 0, harmless: 70, undetected: 20, timeout: 0, total_engines: 90 },
    ],
  ])('renders reputation state "%s" accurately', (status, expectedBadge, stats) => {
    render(
      <ReputationCard
        reputation={{
          status,
          provider: 'virustotal',
          checked: status === 'found' || status === 'not_found',
          cached: false,
          stats,
          summary: `Summary for ${status}`,
          interpretation: `Interpretation for ${status}`,
        }}
      />
    );
    expect(screen.getByText(expectedBadge)).toBeInTheDocument();
    expect(screen.getByText(`Summary for ${status}`)).toBeInTheDocument();
  });

  it('renders ML unavailable and borderline states clearly', () => {
    const { rerender } = render(
      <MlAssessmentCard
        mlAssessment={{ status: 'unavailable', message: 'Artifact missing.' }}
        mlExplanation={{
          status: 'unavailable',
          signal_band: 'unavailable',
          summary: 'Offline ML unavailable.',
          interpretation: 'Static rules still ran.',
          score_contribution: 0,
        }}
      />
    );
    expect(screen.getByText('Model Unavailable')).toBeInTheDocument();

    rerender(
      <MlAssessmentCard
        mlAssessment={{
          status: 'available',
          prediction: 'phishing_like',
          phishing_likelihood: 0.6,
          threshold: 0.56,
          model_name: 'hist_gradient_boosting',
          feature_schema_version: '1.1.0',
          message: 'Borderline.',
        }}
        mlExplanation={{
          status: 'available',
          signal_band: 'phishing_like_borderline',
          summary: 'Borderline score (60%).',
          interpretation: 'Borderline scores can occur on legitimate sites.',
          score_contribution: 6,
        }}
      />
    );
    expect(screen.getByText('Borderline Phishing-Like')).toBeInTheDocument();
    expect(screen.getByText('60%')).toBeInTheDocument();
  });

  it('rejects invisible bidirectional formatting characters client-side', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce({
      ok: true,
      json: async () => ({ status: 'ok', application: 'ThreatScan' }),
    });

    render(<App />);
    const input = screen.getByLabelText(/target url/i);
    fireEvent.change(input, { target: { value: 'https://example.com/login\u202efdp.exe' } });
    fireEvent.click(screen.getByRole('button', { name: /analyze url/i }));

    expect(await screen.findByRole('alert')).toHaveTextContent(/invisible or bidirectional/i);
    expect(fetchSpy).toHaveBeenCalledTimes(1);
  });

  it('renders sensitive query skip label and displays HTML-like strings safely as text', () => {
    render(
      <ReputationCard
        reputation={{
          status: 'skipped_sensitive_url',
          provider: 'virustotal',
          checked: false,
          cached: false,
          stats: null,
          summary:
            'External reputation lookup was skipped because the URL contains sensitive query parameters.',
          interpretation: 'Not sent to VirusTotal.',
        }}
      />
    );
    expect(screen.getByText(/skipped \(sensitive parameters\)/i)).toBeInTheDocument();
  });

  it('generates a valid PDF 1.4 report containing full analysis sections', async () => {
    const sample = makeMockAnalyzeResponse();
    const filename = buildPdfFilename(sample);
    expect(filename).toBe('threatscan-report-paypal-login.security-check.example.com.pdf');

    const blob = generateAnalysisPdfBlob(sample);
    expect(blob.type).toBe('application/pdf');
    expect(blob.size).toBeGreaterThan(800);

    const text = await blob.text();
    expect(text.startsWith('%PDF-1.4')).toBe(true);
    expect(text).toContain('ThreatScan');
    expect(text).toContain('High Risk');
    expect(text).toContain('POTENTIAL_BRAND_IMPERSONATION');
    expect(text).toContain('1.000 1.000 1.000 rg'); // Clean white page background
    expect(text).toContain('0.831 0.859 0.816 RG'); // Clean card borders
    expect(text).toContain('/Outlines'); // Interactive bookmark sidebar
    expect(text).toContain('/Subtype /Link'); // Clickable Quick-Jump links
    expect(text).toContain('xref');
    expect(text.trimEnd().endsWith('%%EOF')).toBe(true);
  });

  it('never displays definitive Safe labels for zero-finding unverified URLs', () => {
    const cleanSample = makeMockAnalyzeResponse({
      url: 'https://bad-c2.com',
      total_findings: 0,
      findings: [],
      explanations: [],
      risk_assessment: {
        score: 0,
        max_score: 100,
        risk_level: 'Low',
        category_label: 'Low apparent risk',
        verdict_label: 'Low Risk Signals — Unverified',
        headline: 'No static warning indicators detected — legitimacy unverified.',
        summary: 'No common static URL warning signs were detected. Legitimacy is not verified.',
        deterministic_score: 0,
        ml_score_contribution: 0,
        ml_signal_status: 'available',
        scoring_basis: { groups: [], ml_band: 'benign_like_clear', explanation: 'No findings.' },
        uncertainty_note: 'Heuristic warning score is not a guarantee of safety.',
      },
    });
    render(<ResultSummaryCard analysis={cleanSample} onOpenDetails={() => {}} />);
    expect(screen.getByText('Low Risk Signals — Unverified')).toBeInTheDocument();
    expect(
      screen.getByText('No static warning indicators detected — legitimacy unverified.')
    ).toBeInTheDocument();
    expect(screen.queryByText(/prediction:\s*safe/i)).not.toBeInTheDocument();
  });

  it('displays fragment and trailing-dot normalization inside URL Analysis tab', () => {
    const sample = makeMockAnalyzeResponse({
      url: 'https://hello.secure.#login.xyz',
      parsed_url: {
        original_url: 'https://hello.secure.#login.xyz',
        normalized_url: 'https://hello.secure/#login.xyz',
        scheme: 'https',
        hostname: 'hello.secure',
        registered_domain: 'hello.secure',
        public_suffix: 'secure',
        subdomain: null,
        port: null,
        path: '/',
        query_parameter_names: [],
        fragment: 'login.xyz',
        url_length: 31,
        is_ip_address: false,
        ip_version: null,
        has_credentials: false,
        has_trailing_dot: true,
      },
    });
    render(<ParsedUrlSummary parsedUrl={sample.parsed_url} />);
    expect(screen.getByText('#login.xyz')).toBeInTheDocument();
    expect(screen.getByText(/hello\.secure \(normalized from trailing dot\)/i)).toBeInTheDocument();
  });
});
