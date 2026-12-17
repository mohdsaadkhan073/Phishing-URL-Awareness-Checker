/**
 * Zero-dependency, print-ready Light-themed interactive PDF 1.4 report generator for ThreatScan.
 *
 * Features:
 * - Crisp white canvas (#FFFFFF) with generous padding, subtle borders (#D4DBD0),
 *   structured card sections, dark ThreatScan shield badge, and high-contrast severity colors.
 * - Interactive PDF Document Outlines (/Outlines bookmark sidebar) for every section.
 * - Clickable PDF /Link annotations (/Subtype /Link /Dest) on Quick-Jump navigation pills
 *   and Back-to-Top footer links.
 */

import {
  formatCacheLabel,
  formatMlShortLabel,
  formatReputationShortLabel,
  formatRiskPredictionLabel,
  getOverallVerdictHeading,
} from './statusLabels';

const PAGE_W = 612;
const PAGE_H = 792;
const MARGIN_X = 40;
const CONTENT_W = PAGE_W - MARGIN_X * 2;
const TOP_Y = 744;
const BOTTOM_Y = 56;

const C = {
  bgMain: [1.0, 1.0, 1.0], // #FFFFFF
  bgHeader: [0.969, 0.976, 0.961], // #F7F9F5
  bgCard: [1.0, 1.0, 1.0], // #FFFFFF
  bgSubtle: [0.961, 0.969, 0.953], // #F5F7F3
  bgTrack: [0.914, 0.929, 0.902], // #E9EDE6
  obsidian: [0.094, 0.11, 0.086], // #181B16
  lime: [0.776, 0.953, 0.416], // #C6F36A
  accentDark: [0.216, 0.369, 0.082], // #375E15 (high-contrast olive on white)
  textPrimary: [0.094, 0.11, 0.086], // #181B16
  textSecondary: [0.29, 0.322, 0.271], // #4A5245
  textMuted: [0.451, 0.486, 0.427], // #737C6D
  borderSubtle: [0.831, 0.859, 0.816], // #D4DBD0
  borderStrong: [0.698, 0.737, 0.671], // #B2BCAB
  infoFg: [0.137, 0.365, 0.62], // #235D9E
  infoBg: [0.922, 0.957, 0.992], // #EBF4FD
};

function riskPalette(riskLevel) {
  switch (riskLevel) {
    case 'Low':
      return { fg: [0.086, 0.494, 0.22], bg: [0.91, 0.976, 0.933] };
    case 'Moderate':
      return { fg: [0.659, 0.42, 0.024], bg: [0.996, 0.961, 0.878] };
    case 'High':
      return { fg: [0.761, 0.31, 0.047], bg: [0.996, 0.933, 0.898] };
    case 'Very High':
      return { fg: [0.745, 0.145, 0.145], bg: [0.992, 0.914, 0.914] };
    default:
      return { fg: C.infoFg, bg: C.infoBg };
  }
}

function severityPalette(sev) {
  switch (sev) {
    case 'high':
      return riskPalette('High');
    case 'medium':
      return riskPalette('Moderate');
    case 'low':
      return { fg: C.infoFg, bg: C.infoBg };
    default:
      return { fg: C.textSecondary, bg: C.bgSubtle };
  }
}

function rgbFill(rgb) {
  return `${rgb[0].toFixed(3)} ${rgb[1].toFixed(3)} ${rgb[2].toFixed(3)} rg`;
}

function rgbStroke(rgb) {
  return `${rgb[0].toFixed(3)} ${rgb[1].toFixed(3)} ${rgb[2].toFixed(3)} RG`;
}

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

function wrapText(text, maxChars) {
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

function drawTextCmd(x, y, text, { font = 'F1', size = 9.5, color = C.textPrimary } = {}) {
  return `BT /${font} ${size} Tf ${rgbFill(color)} 1 0 0 1 ${x.toFixed(1)} ${y.toFixed(1)} Tm (${escapePdfString(text)}) Tj ET`;
}

function drawBoxCmd(x, yBottom, w, h, { fill = null, stroke = null, lineWidth = 0.85 } = {}) {
  const parts = [];
  if (fill) {
    parts.push(`${rgbFill(fill)} ${x.toFixed(1)} ${yBottom.toFixed(1)} ${w.toFixed(1)} ${h.toFixed(1)} re f`);
  }
  if (stroke) {
    parts.push(
      `${lineWidth.toFixed(2)} w ${rgbStroke(stroke)} ${x.toFixed(1)} ${yBottom.toFixed(1)} ${w.toFixed(1)} ${h.toFixed(1)} re S`
    );
  }
  return parts.join('\n');
}

function drawShieldBadgeCommands(x, topY, boxSize = 30) {
  const ops = [];
  ops.push(drawBoxCmd(x, topY - boxSize, boxSize, boxSize, { fill: C.obsidian, stroke: C.accentDark, lineWidth: 0.9 }));
  const scale = boxSize / 32;
  const tx = (px) => x + px * scale;
  const ty = (py) => topY - py * scale;
  ops.push(`1.5 w ${rgbStroke(C.lime)}`);
  ops.push(
    `${tx(16).toFixed(1)} ${ty(4.5).toFixed(1)} m ` +
      `${tx(25.2).toFixed(1)} ${ty(8.3).toFixed(1)} l ` +
      `${tx(25.2).toFixed(1)} ${ty(15.3).toFixed(1)} l ` +
      `${tx(21.25).toFixed(1)} ${ty(21.1).toFixed(1)} l ` +
      `${tx(16).toFixed(1)} ${ty(27.2).toFixed(1)} l ` +
      `${tx(10.75).toFixed(1)} ${ty(21.1).toFixed(1)} l ` +
      `${tx(6.8).toFixed(1)} ${ty(15.3).toFixed(1)} l ` +
      `${tx(6.8).toFixed(1)} ${ty(8.3).toFixed(1)} l h S`
  );
  ops.push(
    `${tx(10).toFixed(1)} ${ty(15.5).toFixed(1)} m ${tx(22).toFixed(1)} ${ty(15.5).toFixed(1)} l S`
  );
  ops.push(
    `${rgbFill(C.lime)} ${(tx(16) - 2.1 * scale).toFixed(1)} ${(ty(15.5) - 2.1 * scale).toFixed(1)} ${(4.2 * scale).toFixed(1)} ${(4.2 * scale).toFixed(1)} re f`
  );
  return ops.join('\n');
}

function buildInteractiveWhitePdf(analysis) {
  const risk = analysis.risk_assessment;
  const parsed = analysis.parsed_url;
  const ml = analysis.ml_assessment;
  const mlExp = analysis.ml_explanation;
  const rep = analysis.reputation;
  const cacheStatus = analysis.cache?.status || 'miss';
  const rPal = riskPalette(risk.risk_level);

  const pages = [];
  const anchors = {};
  const quickJumpLinks = [];

  const startNewPage = () => {
    const page = {
      cmds: [
        // Clean crisp white page canvas with subtle page frame
        drawBoxCmd(0, 0, PAGE_W, PAGE_H, { fill: C.bgMain }),
        drawBoxCmd(20, 20, PAGE_W - 40, PAGE_H - 40, { stroke: C.borderSubtle, lineWidth: 0.85 }),
      ],
      links: [],
      y: TOP_Y,
    };
    pages.push(page);
    return page;
  };

  let curPage = startNewPage();

  const ensureHeight = (neededH) => {
    if (curPage.y - neededH < BOTTOM_Y) {
      curPage = startNewPage();
    }
  };

  const drawCard = (linesSpec, { accentColor = null, sectionId = null, sectionTitle = null } = {}) => {
    const padTop = 15;
    const padBottom = 13;
    const lineH = 14;
    const innerH = linesSpec.reduce((acc, item) => acc + (item.gap || lineH), 0);
    const totalH = padTop + innerH + padBottom;

    ensureHeight(totalH + 14);
    if (sectionId && !anchors[sectionId]) {
      anchors[sectionId] = {
        pageIndex: pages.length - 1,
        y: Math.min(PAGE_H - 22, curPage.y + 10),
        title: sectionTitle || sectionId,
      };
    }

    const boxBottom = curPage.y - totalH;
    curPage.cmds.push(
      drawBoxCmd(MARGIN_X, boxBottom, CONTENT_W, totalH, {
        fill: C.bgCard,
        stroke: C.borderSubtle,
        lineWidth: 0.9,
      })
    );
    if (accentColor) {
      curPage.cmds.push(drawBoxCmd(MARGIN_X, boxBottom, 3.5, totalH, { fill: accentColor }));
    }

    let cursorY = curPage.y - padTop - 5;
    for (const item of linesSpec) {
      if (item.type === 'eyebrow') {
        curPage.cmds.push(
          drawTextCmd(MARGIN_X + 16, cursorY, item.text, { font: 'F3', size: 7.5, color: C.accentDark })
        );
      } else if (item.type === 'heading') {
        curPage.cmds.push(
          drawTextCmd(MARGIN_X + 16, cursorY, item.text, { font: 'F2', size: 11.5, color: C.textPrimary })
        );
      } else if (item.type === 'divider') {
        curPage.cmds.push(
          drawBoxCmd(MARGIN_X + 16, cursorY + 4, CONTENT_W - 32, 0.7, { fill: C.borderSubtle })
        );
      } else if (item.type === 'spacer') {
        // Pure whitespace spacer
      } else if (item.type === 'meter') {
        const trackW = CONTENT_W - 146;
        const pct = Math.max(0, Math.min(1, risk.score / Math.max(1, risk.max_score)));
        curPage.cmds.push(
          drawTextCmd(MARGIN_X + 16, cursorY + 2, `${risk.score} / ${risk.max_score}`, {
            font: 'F3',
            size: 13,
            color: rPal.fg,
          })
        );
        curPage.cmds.push(
          drawBoxCmd(MARGIN_X + 112, cursorY + 1, trackW, 9.5, {
            fill: C.bgTrack,
            stroke: C.borderStrong,
            lineWidth: 0.7,
          })
        );
        if (pct > 0) {
          curPage.cmds.push(
            drawBoxCmd(MARGIN_X + 112, cursorY + 1, Math.max(4, trackW * pct), 9.5, { fill: rPal.fg })
          );
        }
      } else {
        curPage.cmds.push(
          drawTextCmd(MARGIN_X + 16 + (item.indent || 0) * 8, cursorY, item.text, {
            font: item.font || 'F1',
            size: item.size || 9.3,
            color: item.color || C.textSecondary,
          })
        );
      }
      cursorY -= item.gap || lineH;
    }

    curPage.y = boxBottom - 14;
  };

  // --- Clean Header Banner on Page 1 ---
  const bannerH = 98;
  const bannerBottom = curPage.y - bannerH;
  curPage.cmds.push(
    drawBoxCmd(MARGIN_X, bannerBottom, CONTENT_W, bannerH, {
      fill: C.bgHeader,
      stroke: C.borderStrong,
      lineWidth: 1,
    })
  );
  // Crisp Obsidian top stripe
  curPage.cmds.push(drawBoxCmd(MARGIN_X, curPage.y - 3, CONTENT_W, 3, { fill: C.obsidian }));
  curPage.cmds.push(drawShieldBadgeCommands(MARGIN_X + 14, curPage.y - 13, 30));
  curPage.cmds.push(
    drawTextCmd(MARGIN_X + 54, curPage.y - 25, 'ThreatScan', {
      font: 'F3',
      size: 14,
      color: C.textPrimary,
    })
  );
  curPage.cmds.push(
    drawTextCmd(MARGIN_X + 54, curPage.y - 38, 'STATIC URL ANALYSIS REPORT', {
      font: 'F3',
      size: 7.5,
      color: C.accentDark,
    })
  );

  // Severity-colored Prediction Badge pill top-right
  const predText = formatRiskPredictionLabel(risk.risk_level);
  const badgeW = Math.max(122, predText.length * 5.6 + 18);
  const badgeX = MARGIN_X + CONTENT_W - badgeW - 14;
  const badgeY = curPage.y - 35;
  curPage.cmds.push(
    drawBoxCmd(badgeX, badgeY, badgeW, 19, { fill: rPal.bg, stroke: rPal.fg, lineWidth: 1.0 })
  );
  curPage.cmds.push(
    drawTextCmd(badgeX + 9, badgeY + 6, predText, { font: 'F2', size: 8.5, color: rPal.fg })
  );

  // Submitted URL + Meta inside header
  const urlLines = wrapText(`Target: ${parsed.normalized_url}`, 80).slice(0, 2);
  urlLines.forEach((line, i) => {
    curPage.cmds.push(
      drawTextCmd(MARGIN_X + 14, curPage.y - 60 - i * 12, line, {
        font: 'F3',
        size: 8.4,
        color: C.textPrimary,
      })
    );
  });
  curPage.cmds.push(
    drawTextCmd(
      MARGIN_X + 14,
      bannerBottom + 10,
      `Source: ${formatCacheLabel(cacheStatus)}   |   Generated: ${new Date().toISOString().replace('T', ' ').slice(0, 19)} UTC`,
      { font: 'F1', size: 8, color: C.textMuted }
    )
  );
  curPage.y = bannerBottom - 12;

  // --- Interactive Quick-Jump Navigation Bar ---
  const navH = 36;
  const navBottom = curPage.y - navH;
  curPage.cmds.push(
    drawBoxCmd(MARGIN_X, navBottom, CONTENT_W, navH, {
      fill: C.bgSubtle,
      stroke: C.borderSubtle,
      lineWidth: 0.85,
    })
  );
  curPage.cmds.push(
    drawTextCmd(MARGIN_X + 12, navBottom + 14.5, 'SECTIONS:', {
      font: 'F3',
      size: 7.3,
      color: C.textMuted,
    })
  );

  const navTargets = [
    { id: 'overview', label: '1. Overview' },
    { id: 'url', label: '2. URL' },
    { id: 'findings', label: '3. Findings' },
    { id: 'ml', label: '4. ML' },
    { id: 'reputation', label: '5. Reputation' },
    { id: 'score', label: '6. Score & Tips' },
  ];
  let pillX = MARGIN_X + 68;
  for (const nav of navTargets) {
    const pw = nav.label.length * 4.7 + 16;
    const py = navBottom + 8.5;
    const ph = 18.5;
    curPage.cmds.push(
      drawBoxCmd(pillX, py, pw, ph, {
        fill: C.bgMain,
        stroke: C.borderStrong,
        lineWidth: 0.8,
      })
    );
    curPage.cmds.push(
      drawTextCmd(pillX + 8, py + 6, nav.label, { font: 'F2', size: 7.8, color: C.accentDark })
    );
    quickJumpLinks.push({
      pageIndex: 0,
      rect: [pillX, py, pillX + pw, py + ph],
      targetId: nav.id,
    });
    pillX += pw + 6;
  }
  curPage.y = navBottom - 16;

  // --- Section 1: Overview ---
  const overviewItems = [
    { type: 'eyebrow', text: '01 / OVERALL ASSESSMENT', gap: 12 },
    { type: 'heading', text: getOverallVerdictHeading(risk.risk_level), gap: 17 },
    { type: 'meter', gap: 20 },
    ...wrapText(risk.summary, 80).map((t) => ({ text: t, color: C.textPrimary, gap: 13.5 })),
    { type: 'spacer', gap: 4 },
    { type: 'divider', gap: 10 },
    {
      text: `Category: ${risk.category_label}   |   ML: ${formatMlShortLabel(ml.status, ml.prediction)}   |   Reputation: ${formatReputationShortLabel(rep.status)}`,
      color: C.textSecondary,
      gap: 13.5,
    },
  ];
  if (risk.uncertainty_note) {
    overviewItems.push({ type: 'spacer', gap: 3 });
    wrapText(`Note: ${risk.uncertainty_note}`, 82).forEach((t) =>
      overviewItems.push({ text: t, color: C.textMuted, size: 8.4, gap: 12 })
    );
  }
  drawCard(overviewItems, {
    accentColor: rPal.fg,
    sectionId: 'overview',
    sectionTitle: '1. Overview & Prediction',
  });

  // --- Section 2: URL Analysis ---
  const urlSpecs = [
    { type: 'eyebrow', text: '02 / STATIC URL DECOMPOSITION', gap: 12 },
    { type: 'heading', text: 'Parsed URL Structure', gap: 16 },
    { type: 'divider', gap: 10 },
    {
      text: `Scheme: ${parsed.scheme.toUpperCase()}   |   Port: ${parsed.port ? parsed.port : 'Default'}   |   Length: ${parsed.url_length} chars`,
      font: 'F3',
      color: C.textPrimary,
      gap: 14,
    },
    ...wrapText(`Hostname: ${parsed.hostname}`, 78).map((t) => ({
      text: t,
      font: 'F3',
      color: C.textPrimary,
      gap: 13.5,
    })),
    {
      text: `Registered Domain: ${parsed.registered_domain || 'None'}   |   Public Suffix: ${parsed.public_suffix || 'None'}`,
      font: 'F3',
      color: C.textSecondary,
      gap: 13.5,
    },
    {
      text: `Subdomain: ${parsed.subdomain || 'None'}   |   IP Address: ${parsed.is_ip_address ? 'Yes' : 'No'}   |   Credentials: ${parsed.has_credentials ? 'Yes' : 'No'}`,
      color: C.textSecondary,
      gap: 13.5,
    },
    ...wrapText(`Path: ${parsed.path}`, 78).map((t) => ({
      text: t,
      font: 'F3',
      color: C.textSecondary,
      gap: 13,
    })),
    ...wrapText(
      `Query Parameters: ${parsed.query_parameter_names?.length ? parsed.query_parameter_names.join(', ') : 'None'}`,
      78
    ).map((t) => ({ text: t, font: 'F3', color: C.textSecondary, gap: 13 })),
  ];
  drawCard(urlSpecs, {
    accentColor: C.infoFg,
    sectionId: 'url',
    sectionTitle: '2. Parsed URL Structure',
  });

  // --- Section 3: Security Findings ---
  if (!analysis.explanations || analysis.explanations.length === 0) {
    drawCard(
      [
        { type: 'eyebrow', text: '03 / DETERMINISTIC RULES', gap: 12 },
        { type: 'heading', text: 'Security Findings (0 Detected)', gap: 16 },
        { type: 'divider', gap: 10 },
        {
          text: 'No common static URL warning signs detected. Absence of warnings does not guarantee website safety.',
          color: C.textSecondary,
          gap: 13.5,
        },
      ],
      {
        accentColor: riskPalette('Low').fg,
        sectionId: 'findings',
        sectionTitle: '3. Security Findings (0)',
      }
    );
  } else {
    analysis.explanations.forEach((exp, idx) => {
      const fPal = severityPalette(exp.importance);
      const specs = [
        ...(idx === 0
          ? [{ type: 'eyebrow', text: `03 / DETERMINISTIC RULES (${analysis.total_findings} TOTAL)`, gap: 12 }]
          : []),
        {
          type: 'heading',
          text: `${idx + 1}. [${exp.importance.toUpperCase()}] ${exp.title}`,
          gap: 15,
        },
        {
          text: `Rule: ${exp.rule_id}   |   Contribution: +${exp.score_contribution} pts`,
          font: 'F3',
          color: fPal.fg,
          gap: 13,
        },
        { type: 'divider', gap: 9 },
        ...wrapText(`Detected: ${exp.what_was_detected}`, 78).map((t) => ({
          text: t,
          color: C.textPrimary,
          gap: 13,
        })),
        ...(exp.why_suspicious
          ? [
              { type: 'spacer', gap: 2 },
              ...wrapText(`Why it matters: ${exp.why_suspicious}`, 78).map((t) => ({
                text: t,
                color: C.textSecondary,
                gap: 13,
              })),
            ]
          : []),
        { type: 'spacer', gap: 2 },
        ...wrapText(`Precaution: ${exp.what_to_be_careful_about}`, 78).map((t) => ({
          text: t,
          color: C.accentDark,
          gap: 13,
        })),
      ];
      drawCard(specs, {
        accentColor: fPal.fg,
        sectionId: idx === 0 ? 'findings' : null,
        sectionTitle: `3. Security Findings (${analysis.total_findings})`,
      });
    });
  }

  // --- Section 4: Machine Learning ---
  const mlSpecs = [
    { type: 'eyebrow', text: '04 / ADVISORY OFFLINE LEXICAL MODEL', gap: 12 },
    {
      type: 'heading',
      text: `Machine Learning Assessment (${formatMlShortLabel(ml.status, ml.prediction)})`,
      gap: 16,
    },
    { type: 'divider', gap: 10 },
  ];
  if (ml.status === 'available') {
    mlSpecs.push({
      text: `Score: ${Math.round((ml.phishing_likelihood || 0) * 100)}%   |   Cutoff: ${Math.round((ml.threshold || 0) * 100)}%   |   Contribution: +${mlExp?.score_contribution ?? risk.ml_score_contribution} pts`,
      font: 'F3',
      color: C.textPrimary,
      gap: 13.5,
    });
    mlSpecs.push({
      text: `Classifier: ${ml.model_name || 'N/A'}   |   Schema: ${ml.feature_schema_version || 'N/A'}`,
      font: 'F3',
      color: C.textMuted,
      gap: 13,
    });
    mlSpecs.push({ type: 'spacer', gap: 3 });
  }
  if (mlExp?.summary) {
    wrapText(mlExp.summary, 80).forEach((t) =>
      mlSpecs.push({ text: t, color: C.textPrimary, gap: 13 })
    );
  }
  if (mlExp?.interpretation) {
    mlSpecs.push({ type: 'spacer', gap: 2 });
    wrapText(mlExp.interpretation, 80).forEach((t) =>
      mlSpecs.push({ text: t, color: C.textSecondary, gap: 13 })
    );
  }
  drawCard(mlSpecs, {
    accentColor: ml.prediction === 'phishing_like' ? riskPalette('High').fg : riskPalette('Low').fg,
    sectionId: 'ml',
    sectionTitle: '4. Machine Learning Assessment',
  });

  // --- Section 5: External Reputation ---
  const repSpecs = [
    { type: 'eyebrow', text: '05 / EXTERNAL THREAT INTELLIGENCE', gap: 12 },
    {
      type: 'heading',
      text: `VirusTotal Reputation (${formatReputationShortLabel(rep.status)})`,
      gap: 16,
    },
    { type: 'divider', gap: 10 },
    ...wrapText(rep.summary || rep.message, 80).map((t) => ({
      text: t,
      color: C.textPrimary,
      gap: 13,
    })),
  ];
  if (rep.interpretation) {
    repSpecs.push({ type: 'spacer', gap: 2 });
    wrapText(rep.interpretation, 80).forEach((t) =>
      repSpecs.push({ text: t, color: C.textSecondary, gap: 13 })
    );
  }
  if (rep.status === 'found' && rep.stats) {
    repSpecs.push({ type: 'spacer', gap: 4 });
    repSpecs.push({
      text: `Malicious: ${rep.stats.malicious}   Suspicious: ${rep.stats.suspicious}   Harmless: ${rep.stats.harmless}   Undetected: ${rep.stats.undetected}   Total: ${rep.stats.total_engines}`,
      font: 'F3',
      color: rep.stats.malicious > 0 ? riskPalette('Very High').fg : C.accentDark,
      gap: 13.5,
    });
  }
  drawCard(repSpecs, {
    accentColor:
      rep.status === 'found' && rep.stats?.malicious > 0 ? riskPalette('Very High').fg : C.infoFg,
    sectionId: 'reputation',
    sectionTitle: '5. VirusTotal Reputation',
  });

  // --- Section 6: Score Breakdown & Recommendations ---
  const scoreSpecs = [
    { type: 'eyebrow', text: '06 / SCORE ATTRIBUTION & PRECAUTIONS', gap: 12 },
    {
      type: 'heading',
      text: `Score Breakdown (${risk.score} / ${risk.max_score}) & Recommendations`,
      gap: 16,
    },
    { type: 'divider', gap: 10 },
    {
      text: `Deterministic Score: ${risk.deterministic_score} pts   |   ML Contribution: ${risk.ml_signal_status === 'available' ? `+${risk.ml_score_contribution} pts` : 'Unavailable'}`,
      font: 'F3',
      color: C.textPrimary,
      gap: 14,
    },
  ];
  if (risk.scoring_basis?.groups?.length) {
    risk.scoring_basis.groups.forEach((grp) => {
      wrapText(
        `- ${grp.group_label}: ${grp.applied_points}/${grp.cap} pts (raw ${grp.raw_points}; rules: ${grp.rule_ids.join(', ')})`,
        78
      ).forEach((t) => scoreSpecs.push({ text: t, color: C.textSecondary, indent: 1, gap: 13 }));
    });
  }
  if (analysis.recommendations?.length) {
    scoreSpecs.push({ type: 'spacer', gap: 4 });
    scoreSpecs.push({ type: 'divider', gap: 10 });
    scoreSpecs.push({ text: 'Recommended Precautions:', font: 'F2', color: C.accentDark, gap: 14 });
    analysis.recommendations.forEach((rec) => {
      wrapText(`- ${rec}`, 78).forEach((t) =>
        scoreSpecs.push({ text: t, color: C.textPrimary, indent: 1, gap: 13 })
      );
    });
  }
  if (analysis.disclaimer) {
    scoreSpecs.push({ type: 'spacer', gap: 4 });
    scoreSpecs.push({ type: 'divider', gap: 10 });
    wrapText(`Disclaimer: ${analysis.disclaimer}`, 82).forEach((t) =>
      scoreSpecs.push({ text: t, color: C.textMuted, size: 8.4, gap: 12 })
    );
  }
  drawCard(scoreSpecs, {
    accentColor: C.accentDark,
    sectionId: 'score',
    sectionTitle: '6. Score Breakdown & Precautions',
  });

  // --- Assemble PDF 1.4 Objects (Pages, Contents, QuickJump Link Annots, Outlines Bookmarks) ---
  const objects = [];
  const pushPlaceholder = () => {
    objects.push('');
    return objects.length;
  };

  const catalogId = pushPlaceholder(); // 1
  const pagesId = pushPlaceholder(); // 2
  const f1Id = pushPlaceholder(); // 3
  const f2Id = pushPlaceholder(); // 4
  const f3Id = pushPlaceholder(); // 5

  objects[f1Id - 1] = `${f1Id} 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n`;
  objects[f2Id - 1] = `${f2Id} 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n`;
  objects[f3Id - 1] = `${f3Id} 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold >>\nendobj\n`;

  const pageIds = pages.map(() => pushPlaceholder());
  const contentIds = pages.map(() => pushPlaceholder());

  const pageAnnotIds = pages.map(() => []);
  pages.forEach((p, idx) => {
    p.cmds.push(
      drawTextCmd(MARGIN_X, 29, `ThreatScan — Page ${idx + 1} of ${pages.length}`, {
        font: 'F3',
        size: 7.8,
        color: C.textMuted,
      })
    );
    if (idx > 0) {
      const topLabel = '[Back to Top]';
      const tx = PAGE_W - MARGIN_X - 66;
      const ty = 25;
      p.cmds.push(
        drawBoxCmd(tx, ty, 66, 15, { fill: C.bgSubtle, stroke: C.borderStrong, lineWidth: 0.75 })
      );
      p.cmds.push(
        drawTextCmd(tx + 7, ty + 4.5, topLabel, { font: 'F3', size: 7.5, color: C.accentDark })
      );
      const annotId = pushPlaceholder();
      objects[annotId - 1] =
        `${annotId} 0 obj\n<< /Type /Annot /Subtype /Link /Rect [${tx.toFixed(1)} ${ty.toFixed(1)} ${(tx + 66).toFixed(1)} ${(ty + 15).toFixed(1)}] /Border [0 0 0] /Dest [${pageIds[0]} 0 R /XYZ 0 ${PAGE_H} 0] >>\nendobj\n`;
      pageAnnotIds[idx].push(annotId);
    }
  });

  for (const link of quickJumpLinks) {
    const target = anchors[link.targetId];
    if (!target) {
      continue;
    }
    const annotId = pushPlaceholder();
    const [x1, y1, x2, y2] = link.rect;
    objects[annotId - 1] =
      `${annotId} 0 obj\n<< /Type /Annot /Subtype /Link /Rect [${x1.toFixed(1)} ${y1.toFixed(1)} ${x2.toFixed(1)} ${y2.toFixed(1)}] /Border [0 0 0] /Dest [${pageIds[target.pageIndex]} 0 R /XYZ 0 ${target.y.toFixed(1)} 0] >>\nendobj\n`;
    pageAnnotIds[link.pageIndex].push(annotId);
  }

  const orderedOutlineKeys = ['overview', 'url', 'findings', 'ml', 'reputation', 'score'].filter(
    (k) => Boolean(anchors[k])
  );
  const outlinesRootId = pushPlaceholder();
  const outlineItemIds = orderedOutlineKeys.map(() => pushPlaceholder());

  if (outlineItemIds.length > 0) {
    objects[outlinesRootId - 1] =
      `${outlinesRootId} 0 obj\n<< /Type /Outlines /First ${outlineItemIds[0]} 0 R /Last ${outlineItemIds[outlineItemIds.length - 1]} 0 R /Count ${outlineItemIds.length} >>\nendobj\n`;
    orderedOutlineKeys.forEach((key, idx) => {
      const target = anchors[key];
      const itemId = outlineItemIds[idx];
      const prevEntry = idx > 0 ? `/Prev ${outlineItemIds[idx - 1]} 0 R ` : '';
      const nextEntry =
        idx < outlineItemIds.length - 1 ? `/Next ${outlineItemIds[idx + 1]} 0 R ` : '';
      objects[itemId - 1] =
        `${itemId} 0 obj\n<< /Title (${escapePdfString(target.title)}) /Parent ${outlinesRootId} 0 R ${prevEntry}${nextEntry}/Dest [${pageIds[target.pageIndex]} 0 R /XYZ 0 ${target.y.toFixed(1)} 0] >>\nendobj\n`;
    });
  } else {
    objects[outlinesRootId - 1] =
      `${outlinesRootId} 0 obj\n<< /Type /Outlines /Count 0 >>\nendobj\n`;
  }

  objects[catalogId - 1] =
    `${catalogId} 0 obj\n<< /Type /Catalog /Pages ${pagesId} 0 R /Outlines ${outlinesRootId} 0 R /PageMode /UseOutlines >>\nendobj\n`;
  objects[pagesId - 1] =
    `${pagesId} 0 obj\n<< /Type /Pages /Kids [ ${pageIds.map((id) => `${id} 0 R`).join(' ')} ] /Count ${pages.length} >>\nendobj\n`;

  pages.forEach((p, idx) => {
    const pageId = pageIds[idx];
    const contentId = contentIds[idx];
    const annotsEntry =
      pageAnnotIds[idx].length > 0
        ? ` /Annots [ ${pageAnnotIds[idx].map((a) => `${a} 0 R`).join(' ')} ]`
        : '';
    const stream = `${p.cmds.join('\n')}\n`;

    objects[pageId - 1] =
      `${pageId} 0 obj\n<< /Type /Page /Parent ${pagesId} 0 R /MediaBox [0 0 ${PAGE_W} ${PAGE_H}] /Resources << /Font << /F1 ${f1Id} 0 R /F2 ${f2Id} 0 R /F3 ${f3Id} 0 R >> >> /Contents ${contentId} 0 R${annotsEntry} >>\nendobj\n`;
    objects[contentId - 1] =
      `${contentId} 0 obj\n<< /Length ${stream.length} >>\nstream\n${stream}endstream\nendobj\n`;
  });

  let pdf = '%PDF-1.4\n';
  const offsets = [0];
  for (const objStr of objects) {
    offsets.push(pdf.length);
    pdf += objStr;
  }

  const xrefOffset = pdf.length;
  pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i < offsets.length; i += 1) {
    pdf += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root ${catalogId} 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
  return pdf;
}

export function generateAnalysisPdfBlob(analysis) {
  const pdfString = buildInteractiveWhitePdf(analysis);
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
