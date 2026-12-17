/**
 * Zero-dependency pure-JavaScript PDF 1.4 report generator for ThreatScan.
 *
 * Builds a valid multi-page binary PDF containing the entire ThreatScan
 * analysis report (Overview, URL Analysis, Findings, ML, Reputation,
 * Score Breakdown, Recommendations, and Limitations) without external libraries
 * or visiting any submitted URLs.
 */

import {
  formatCacheLabel,
  formatMlShortLabel,
  formatReputationShortLabel,
  formatRiskPredictionLabel,
  formatUtcTimestamp,
} from './statusLabels';

const PAGE_WIDTH = 612;
const PAGE_HEIGHT = 792;
const MARGIN_X = 48;
const TOP_Y = 742;
const BOTTOM_Y = 54;
const MAX_LINE_CHARS = 86;

function sanitizePdfAscii(text) {
  return String(text ?? '')
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201C\u201D]/g, '"')
    .replace(/[\u2013\u2014]/g, '-')
    .replace(/[^\x20-\x7E]/g, '?');
}

function escapePdfString(text) {
  return sanitizePdfAscii(text)
    .replace(/\\/g, '\\\\')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)');
}

function wrapText(text, maxChars = MAX_LINE_CHARS) {
  const cleaned = sanitizePdfAscii(text).trim();
  if (!cleaned) {
    return [''];
  }
  const words = cleaned.split(/\s+/);
  const lines = [];
  let current = '';

  for (const word of words) {
    if (word.length > maxChars) {
      if (current) {
        lines.push(current);
        current = '';
      }
      for (let i = 0; i < word.length; i += maxChars) {
        lines.push(word.slice(i, i + maxChars));
      }
      continue;
    }

    const candidate = current ? `${current} ${word}` : word;
    if (candidate.length <= maxChars) {
      current = candidate;
    } else {
      lines.push(current);
      current = word;
    }
  }
  if (current) {
    lines.push(current);
  }
  return lines;
}

function buildReportLines(analysis) {
  const risk = analysis.risk_assessment;
  const parsed = analysis.parsed_url;
  const ml = analysis.ml_assessment;
  const mlExp = analysis.ml_explanation;
  const rep = analysis.reputation;
  const cacheStatus = analysis.cache?.status || 'miss';
  const lines = [];

  const pushHeading = (title) => {
    lines.push({ kind: 'spacer', h: 8 });
    lines.push({ kind: 'heading', text: title });
    lines.push({ kind: 'rule' });
  };

  const pushParagraph = (text, indent = 0) => {
    const wrapped = wrapText(text, MAX_LINE_CHARS - indent);
    wrapped.forEach((line) => {
      lines.push({ kind: 'body', text: line, indent });
    });
  };

  const pushKV = (label, value) => {
    const combined = `${label}: ${value}`;
    const wrapped = wrapText(combined, MAX_LINE_CHARS);
    wrapped.forEach((line, idx) => {
      lines.push({ kind: 'body', text: line, indent: idx === 0 ? 0 : 2 });
    });
  };

  lines.push({ kind: 'title', text: 'ThreatScan — URL Analysis Report' });
  pushKV('Report Generated (UTC)', new Date().toISOString().replace('T', ' ').slice(0, 19));
  pushKV('Analyzed URL', parsed.original_url);
  pushKV('Normalized URL', parsed.normalized_url);
  pushKV('Result Source', formatCacheLabel(cacheStatus));
  if (analysis.cache?.cached_at) {
    pushKV('Cached At', formatUtcTimestamp(analysis.cache.cached_at));
  }

  pushHeading('1. Overview & Heuristic Assessment');
  pushKV('Prediction', formatRiskPredictionLabel(risk.risk_level));
  pushKV('Risk Category', `${risk.category_label} (${risk.score} / ${risk.max_score})`);
  pushKV('Summary', risk.summary);
  if (risk.uncertainty_note) {
    pushKV('Uncertainty & Limitations', risk.uncertainty_note);
  }

  pushHeading('2. Parsed URL Structure');
  pushKV('Scheme', parsed.scheme.toUpperCase());
  pushKV('Hostname', parsed.hostname);
  pushKV('Registered Domain', parsed.registered_domain || 'None');
  pushKV('Subdomain', parsed.subdomain || 'None');
  pushKV('Public Suffix', parsed.public_suffix || 'None');
  pushKV('Port', parsed.port ? String(parsed.port) : 'Default');
  pushKV('Path', parsed.path);
  pushKV(
    'Query Parameter Names',
    parsed.query_parameter_names?.length ? parsed.query_parameter_names.join(', ') : 'None'
  );
  pushKV('URL Length', `${parsed.url_length} characters`);
  pushKV(
    'IP Literal / Embedded Credentials',
    `IP: ${parsed.is_ip_address ? 'Yes' : 'No'} | Credentials: ${parsed.has_credentials ? 'Yes' : 'No'}`
  );

  pushHeading(`3. Security Findings (${analysis.total_findings})`);
  if (!analysis.explanations || analysis.explanations.length === 0) {
    pushParagraph(
      'No static URL warning signs detected. Absence of warnings does not guarantee website safety.'
    );
  } else {
    analysis.explanations.forEach((exp, idx) => {
      pushParagraph(
        `${idx + 1}. [${exp.importance.toUpperCase()}] ${exp.title} (${exp.rule_id}, +${exp.score_contribution} pts)`
      );
      pushParagraph(`Detected: ${exp.what_was_detected}`, 3);
      if (exp.why_suspicious) {
        pushParagraph(`Why it matters: ${exp.why_suspicious}`, 3);
      }
      pushParagraph(`Precaution: ${exp.what_to_be_careful_about}`, 3);
    });
  }

  pushHeading('4. Machine Learning Assessment');
  pushKV('ML Signal', formatMlShortLabel(ml.status, ml.prediction));
  if (ml.status === 'available') {
    pushKV(
      'Model Score / Threshold',
      `${Math.round((ml.phishing_likelihood || 0) * 100)}% / ${Math.round((ml.threshold || 0) * 100)}%`
    );
    pushKV('Score Contribution', `+${mlExp?.score_contribution ?? risk.ml_score_contribution} pts`);
    pushKV('Classifier / Schema', `${ml.model_name || 'N/A'} (${ml.feature_schema_version || 'N/A'})`);
  }
  if (mlExp?.summary) {
    pushParagraph(mlExp.summary);
  }
  if (mlExp?.interpretation) {
    pushParagraph(mlExp.interpretation);
  }

  pushHeading('5. External Reputation (VirusTotal)');
  pushKV('Status', formatReputationShortLabel(rep.status));
  pushParagraph(rep.summary || rep.message);
  if (rep.interpretation) {
    pushParagraph(rep.interpretation);
  }
  if (rep.status === 'found' && rep.stats) {
    pushKV(
      'Engine Verdicts',
      `Malicious: ${rep.stats.malicious}, Suspicious: ${rep.stats.suspicious}, Harmless: ${rep.stats.harmless}, Undetected: ${rep.stats.undetected}, Total: ${rep.stats.total_engines}`
    );
    if (rep.last_analysis_utc) {
      pushKV('Last Analyzed', formatUtcTimestamp(rep.last_analysis_utc));
    }
  }

  pushHeading('6. Score Breakdown & Recommendations');
  pushKV('Deterministic Rules Score', `${risk.deterministic_score} pts`);
  pushKV(
    'ML Advisory Contribution',
    risk.ml_signal_status === 'available' ? `+${risk.ml_score_contribution} pts` : 'Unavailable'
  );
  if (risk.scoring_basis?.explanation) {
    pushParagraph(risk.scoring_basis.explanation);
  }
  if (risk.scoring_basis?.groups?.length) {
    risk.scoring_basis.groups.forEach((grp) => {
      pushParagraph(
        `- ${grp.group_label}: ${grp.applied_points}/${grp.cap} pts (raw ${grp.raw_points}; rules: ${grp.rule_ids.join(', ')})`,
        2
      );
    });
  }
  if (analysis.recommendations?.length) {
    lines.push({ kind: 'spacer', h: 4 });
    pushParagraph('Recommended Precautions:');
    analysis.recommendations.forEach((rec) => {
      pushParagraph(`- ${rec}`, 2);
    });
  }
  if (analysis.disclaimer) {
    lines.push({ kind: 'spacer', h: 4 });
    pushKV('Disclaimer', analysis.disclaimer);
  }

  return lines;
}

function paginateLines(items) {
  const pages = [[]];
  let y = TOP_Y;

  const ensureSpace = (neededHeight) => {
    if (y - neededHeight < BOTTOM_Y) {
      pages.push([]);
      y = TOP_Y;
    }
  };

  for (const item of items) {
    if (item.kind === 'spacer') {
      if (y > BOTTOM_Y + 20) {
        y -= item.h;
      }
      continue;
    }
    if (item.kind === 'title') {
      ensureSpace(24);
      pages[pages.length - 1].push({ type: 'text', font: 'F2', size: 16, x: MARGIN_X, y, text: item.text });
      y -= 24;
      continue;
    }
    if (item.kind === 'heading') {
      ensureSpace(18);
      pages[pages.length - 1].push({ type: 'text', font: 'F2', size: 11.5, x: MARGIN_X, y, text: item.text });
      y -= 16;
      continue;
    }
    if (item.kind === 'rule') {
      ensureSpace(8);
      pages[pages.length - 1].push({ type: 'line', x1: MARGIN_X, y1: y + 4, x2: PAGE_WIDTH - MARGIN_X, y2: y + 4 });
      y -= 8;
      continue;
    }

    ensureSpace(14);
    pages[pages.length - 1].push({
      type: 'text',
      font: 'F1',
      size: 9.5,
      x: MARGIN_X + (item.indent || 0) * 6,
      y,
      text: item.text,
    });
    y -= 13.5;
  }

  return pages;
}

function buildPdfBinaryString(pages) {
  const objects = [];
  // 1 = Catalog, 2 = Pages, 3 = F1 Helvetica, 4 = F2 Helvetica-Bold, then per page [PageObj, ContentObj]
  const firstPageObjNum = 5;
  const pageRefs = [];

  pages.forEach((_, idx) => {
    pageRefs.push(`${firstPageObjNum + idx * 2} 0 R`);
  });

  objects.push('1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n');
  objects.push(`2 0 obj\n<< /Type /Pages /Kids [ ${pageRefs.join(' ')} ] /Count ${pages.length} >>\nendobj\n`);
  objects.push('3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n');
  objects.push('4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n');

  pages.forEach((commands, idx) => {
    const pageObjNum = firstPageObjNum + idx * 2;
    const contentObjNum = pageObjNum + 1;
    const streamParts = [];
    for (const cmd of commands) {
      if (cmd.type === 'text') {
        streamParts.push(
          `BT /${cmd.font} ${cmd.size} Tf 1 0 0 1 ${cmd.x} ${cmd.y.toFixed(1)} Tm (${escapePdfString(cmd.text)}) Tj ET`
        );
      } else if (cmd.type === 'line') {
        streamParts.push(
          `0.65 w 0.45 0.48 0.42 RG ${cmd.x1} ${cmd.y1.toFixed(1)} m ${cmd.x2} ${cmd.y2.toFixed(1)} l S 0 0 0 RG`
        );
      }
    }
    // Footer page number
    streamParts.push(
      `BT /F1 8 Tf 1 0 0 1 ${MARGIN_X} 28 Tm (ThreatScan — Page ${idx + 1} of ${pages.length}) Tj ET`
    );
    const stream = `${streamParts.join('\n')}\n`;

    objects.push(
      `${pageObjNum} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${PAGE_WIDTH} ${PAGE_HEIGHT}] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents ${contentObjNum} 0 R >>\nendobj\n`
    );
    objects.push(
      `${contentObjNum} 0 obj\n<< /Length ${stream.length} >>\nstream\n${stream}endstream\nendobj\n`
    );
  });

  let pdf = '%PDF-1.4\n';
  const offsets = [0];
  for (const obj of objects) {
    offsets.push(pdf.length);
    pdf += obj;
  }

  const xrefOffset = pdf.length;
  pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i < offsets.length; i += 1) {
    pdf += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
  return pdf;
}

export function generateAnalysisPdfBlob(analysis) {
  const items = buildReportLines(analysis);
  const pages = paginateLines(items);
  const pdfString = buildPdfBinaryString(pages);
  const bytes = new Uint8Array(pdfString.length);
  for (let i = 0; i < pdfString.length; i += 1) {
    bytes[i] = pdfString.charCodeAt(i) & 0xff;
  }
  return new Blob([bytes], { type: 'application/pdf' });
}

export function buildPdfFilename(analysis) {
  const host = (analysis?.parsed_url?.hostname || 'url')
    .toLowerCase()
    .replace(/[^a-z0-9.-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 40);
  return `threatscan-report-${host || 'analysis'}.pdf`;
}

export function downloadAnalysisPdf(analysis) {
  if (!analysis) {
    return;
  }
  const blob = generateAnalysisPdfBlob(analysis);
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = buildPdfFilename(analysis);
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
