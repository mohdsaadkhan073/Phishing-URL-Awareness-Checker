# Phishing URL Awareness Checker
## Phase-wise Development Roadmap

**Project Type:** Hackathon MVP  
**Development Environment:** Antigravity  
**Frontend:** React.js + Vite  
**Backend:** Python + FastAPI  
**Primary Approach:** Static URL Analysis + Optional Threat Intelligence  
**Total Development Budget:** Approximately 120 minutes

---

# 1. Project Objective

Develop a web-based Phishing URL Awareness Checker that examines submitted URLs for common suspicious characteristics, explains potential risks, and encourages safe browsing.

The application must not claim guaranteed phishing detection or absolute website safety.

The objective is to build an explainable security-awareness tool rather than a full-scale antivirus or phishing detection platform.

## Core Principles

1. Explainability over black-box detection.
2. Rule-based URL analysis as the primary detection mechanism.
3. External threat intelligence as an additional verification layer.
4. Safe handling of user-submitted URLs.
5. Clear communication of uncertainty.
6. Simple architecture that can be completed and demonstrated within the hackathon timeframe.

---

# 2. Technology Stack

| Component | Technology |
|---|---|
| Frontend | React.js |
| Frontend Build Tool | Vite |
| Styling | CSS |
| Backend | Python |
| Backend Framework | FastAPI |
| API Communication | REST API |
| URL Parsing | urllib.parse |
| Pattern Detection | Python Regular Expressions |
| Domain Processing | Standard Python libraries and carefully selected public suffix data |
| Threat Intelligence | VirusTotal API (optional) |
| Testing | Pytest |
| Version Control | Git + GitHub |

Avoid unnecessary libraries and infrastructure.

---

# 3. Phase-wise Development Plan

## PHASE 0 — Repository Inspection and Development Planning

**Priority:** Mandatory  
**Estimated Time:** 5 minutes

### Objectives

Before modifying anything, inspect the existing workspace and understand its current state.

### Tasks

1. Inspect existing files and directories.
2. Identify whether frontend or backend code already exists.
3. Identify the available Python and Node.js versions.
4. Check whether required dependencies are installed.
5. Establish the project directory structure.
6. Identify environment and configuration requirements.

### Expected Structure

```text
phishing-url-checker/
│
├── backend/
│   ├── main.py
│   ├── requirements.txt
│   ├── analyzer/
│   ├── intelligence/
│   └── tests/
│
├── frontend/
│   ├── src/
│   ├── public/
│   └── package.json
│
├── docs/
├── .gitignore
└── README.md
```

### Completion Gate

- Existing workspace inspected.
- No unnecessary files overwritten.
- Project structure established.
- Development environment confirmed.

---

## PHASE 1 — Backend Foundation and URL Analysis Engine

**Priority:** Critical  
**Estimated Time:** 25 minutes

This phase establishes the core intelligence of the application.

### 1.1 FastAPI Foundation

Create a FastAPI application with:

- Application initialization.
- CORS configuration for the local React frontend.
- Health-check endpoint.
- URL analysis endpoint.
- Request and response validation.
- Proper error handling.

Required endpoints:

```text
GET  /api/health
POST /api/analyze
```

### 1.2 URL Validation and Parsing

Create a dedicated URL parsing module.

Extract:

- Original URL.
- Normalized URL.
- Protocol.
- Hostname.
- Registered domain, where reliably identifiable.
- Subdomains.
- Port.
- Path.
- Query parameters.
- URL length.

Important:

- Reject unsupported URL schemes.
- Do not automatically prepend HTTPS to ambiguous input without clearly defining that behavior.
- Validate hostname structure.
- Handle malformed URLs.
- Handle Unicode and internationalized domain names safely.
- Avoid unsafe assumptions when determining registered domains.

### 1.3 Static Warning Detection

Implement the following initial rules:

| Rule | Warning |
|---|---|
| IP-based hostname | URL uses an IP address instead of a conventional domain |
| Excessive length | Unusually long URL |
| Authority contains @ | Potentially misleading URL structure |
| Excessive subdomains | Unusually deep hostname structure |
| Punycode | Internationalized hostname represented using punycode |
| Brand impersonation | Possible imitation of a recognized brand |
| HTTP protocol | Connection does not use HTTPS |
| URL shortener | Destination may be concealed |
| Unusual TLD | Domain extension warrants additional scrutiny |
| Suspicious path | Login, verification or account-related patterns requiring contextual review |

### 1.4 Detection Rule Structure

Every rule should return structured information.

Example:

```json
{
  "rule_id": "EXCESSIVE_SUBDOMAINS",
  "title": "Multiple subdomains detected",
  "severity": "medium",
  "score": 10,
  "description": "The hostname contains multiple subdomains, which can sometimes be used to make misleading URLs.",
  "recommendation": "Verify the registered domain before entering sensitive information."
}
```

### Completion Gate

- FastAPI starts successfully.
- URL validation works.
- URL parser extracts expected components.
- Detection rules return structured findings.
- Invalid input does not crash the application.
- Unit tests cover the initial rules.

---

## PHASE 2 — Risk Scoring and Explanation Engine

**Priority:** Critical  
**Estimated Time:** 10 minutes

### Objectives

Convert individual warning signs into an understandable risk assessment.

### 2.1 Heuristic Scoring

Use configurable initial weights.

| Warning | Initial Weight |
|---|---:|
| IP address hostname | 20 |
| Suspicious @ authority pattern | 15 |
| Punycode hostname | 15 |
| Excessive subdomains | 10 |
| Unusually long URL | 10 |
| Brand impersonation pattern | 15 |
| HTTP protocol | 5 |
| URL shortener | 5 |
| Unusual TLD | 5 |

These values are heuristic starting points, not statistically validated probabilities.

Avoid blindly summing correlated signals. Apply appropriate caps and prevent duplicate scoring.

### 2.2 Risk Classification

| Score | Risk Level |
|---|---|
| 0–24 | Low |
| 25–49 | Moderate |
| 50–74 | High |
| 75–100 | Very High |

### 2.3 Explanation Engine

The application must explain:

- What was detected.
- Why the characteristic might be suspicious.
- How the user should interpret the finding.
- What precaution the user should take.

### 2.4 Final Analysis Object

Generate a consistent JSON response.

```json
{
  "url": "https://example.com",
  "risk_score": 0,
  "risk_level": "Low",
  "warnings": [],
  "reputation": {
    "status": "not_checked",
    "message": "External reputation analysis was not performed."
  },
  "recommendations": [],
  "disclaimer": "This checker identifies common warning signs and does not guarantee phishing detection."
}
```

### Completion Gate

- Scoring engine works independently.
- Risk classification matches score thresholds.
- Every warning has an explanation.
- JSON response follows a consistent schema.
- Score is never presented as a probability of phishing.

---

## PHASE 3 — Threat Intelligence Integration

**Priority:** Secondary  
**Estimated Time:** 10 minutes

### Objectives

Add an external reputation layer to complement static URL analysis.

### Preferred Provider

VirusTotal API.

Documentation:

https://docs.virustotal.com/reference/overview

### Tasks

1. Create a separate reputation-checking module.
2. Configure API credentials using environment variables.
3. Implement the provider request.
4. Handle API errors and rate limits.
5. Parse reputation results.
6. Integrate reputation information into the analysis response.

### Important Security Requirements

- Never expose API keys to React.
- Do not send URLs to external providers without making the behavior clear to the user.
- Treat provider responses as untrusted data.
- Handle timeouts.
- Do not allow external provider failure to break static analysis.
- Do not interpret an unreported URL as safe.
- Distinguish between malicious, suspicious, clean, unknown and unavailable results where supported.

### Fallback Behaviour

If API credentials are missing or the provider is unavailable:

```json
{
  "status": "unavailable",
  "message": "External reputation checking is currently unavailable. Static analysis was completed."
}
```

### Completion Gate

- Reputation module is isolated from static analysis.
- API failures are handled gracefully.
- No credentials are exposed.
- Static analysis works without external connectivity.

If this phase exceeds its allocated time, defer integration rather than delaying the remaining phases.

---

## PHASE 4 — React Frontend and Dashboard

**Priority:** Critical  
**Estimated Time:** 25 minutes

### Objectives

Create a clean, modern and user-friendly interface.

The interface should communicate security findings clearly, even to users without technical knowledge.

### 4.1 Main Dashboard

Include:

- Application name and branding.
- Short explanation of the tool.
- URL input field.
- Analyze button.
- Example URL or placeholder.
- Privacy and safety notice.

### 4.2 Analysis Results

Display:

1. Analyzed URL.
2. Overall risk level.
3. Numerical heuristic warning score.
4. Visual score indicator.
5. Detected warning signs.
6. Individual explanations.
7. Threat intelligence status.
8. Safe browsing recommendations.

### 4.3 Visual Design

Preferred design direction:

- Modern cybersecurity dashboard.
- Clean dark or light interface.
- Clear typography.
- Consistent spacing.
- Professional color palette.
- Subtle transitions.
- Responsive layout.
- No unnecessary animations.

Use colors consistently:

- Green: Low warning level.
- Yellow: Moderate warning level.
- Orange: High warning level.
- Red: Very high warning level.

Do not use colors as the only way to communicate risk.

### 4.4 Interaction Requirements

- Display loading state while analysis is running.
- Prevent accidental repeated submissions.
- Display useful API error messages.
- Clear previous results appropriately.
- Handle empty and malformed input.
- Keep analysis results readable on smaller screens.

### Completion Gate

- React application runs.
- Input validation works.
- Backend integration works.
- Analysis results render correctly.
- Loading and error states work.
- Dashboard is responsive.

---

## PHASE 5 — Integration and End-to-End Testing

**Priority:** Critical  
**Estimated Time:** 15 minutes

### Objectives

Verify that all components work together.

### Required Test Cases

#### Test 1: Ordinary URL

```text
https://www.wikipedia.org
```

Expected:
- No obvious suspicious patterns.
- Standard hostname structure.
- HTTPS enabled.
- Low heuristic warning score, subject to actual rules.

#### Test 2: Suspicious-Looking URL

```text
http://paypal-login.security-check.example.com/verify-account
```

Expected:
- Multiple subdomains.
- Brand-related misleading wording.
- HTTP protocol.
- Potentially suspicious URL characteristics.
- Elevated heuristic warning score.

This is a synthetic example under a reserved example domain, not a verified phishing website.

#### Additional Cases

- IP-based URL.
- URL containing @.
- Excessively long URL.
- Punycode URL.
- URL shortener.
- Malformed URL.
- Empty input.
- Unsupported URL scheme.
- Reputation provider unavailable.

### Testing Requirements

- Backend unit tests.
- API integration tests.
- Frontend interaction tests where practical.
- End-to-end manual verification.

### Completion Gate

- Both primary demonstrations work.
- No critical backend exceptions.
- No frontend crashes.
- Risk explanations match triggered rules.
- API failure does not break static analysis.

---

## PHASE 6 — Security Review and Refinement

**Priority:** High  
**Estimated Time:** 10 minutes

### Security Checks

1. Do not automatically visit user-submitted URLs.
2. Do not execute external website scripts.
3. Restrict URL schemes to HTTP and HTTPS.
4. Validate hostnames and parsing results.
5. Protect API credentials.
6. Prevent accidental leakage of submitted URLs.
7. Apply request timeouts and input length limits.
8. Avoid exposing internal exception details.
9. Ensure CORS only permits the intended frontend origin in the configured environment.

### Detection Quality Checks

- Avoid treating HTTPS as proof of safety.
- Avoid treating HTTP as proof of phishing.
- Avoid treating unusual TLDs as definitive threats.
- Avoid simplistic brand matching that flags legitimate subdomains incorrectly.
- Distinguish the actual registered domain from misleading subdomains.
- Explain limitations honestly.

### Completion Gate

The application must remain safe to use and must not make unsupported claims.

---

## PHASE 7 — Documentation and Hackathon Presentation

**Priority:** High  
**Estimated Time:** 10 minutes

### README Requirements

Include:

- Project introduction.
- Problem statement.
- Features.
- Technology stack.
- Architecture.
- Installation instructions.
- Backend startup instructions.
- Frontend startup instructions.
- API endpoint documentation.
- Detection methodology.
- Example test cases.
- Limitations.
- Disclaimer.

### Demonstration Flow

1. Introduce the problem.
2. Explain how phishing URLs deceive users.
3. Open the application.
4. Analyze an ordinary URL.
5. Explain the displayed findings.
6. Analyze a suspicious-looking URL.
7. Explain each warning.
8. Demonstrate reputation-checking status if implemented.
9. Explain the heuristic scoring system.
10. Conclude with limitations and safe browsing recommendations.

### Completion Gate

- Application starts from documented commands.
- README is complete.
- Demonstration URLs are prepared.
- No unsupported detection claims.

---

## PHASE 8 — GitHub and Final Delivery

**Priority:** High  
**Estimated Time:** 5 minutes

### Tasks

1. Initialize Git if not already initialized.
2. Verify `.gitignore`.
3. Exclude virtual environments and `.env`.
4. Review source files.
5. Create meaningful commits.
6. Push the repository.
7. Verify the README and directory structure.
8. Ensure the application still runs after final integration.

### Future Team Contribution Plan

Once the working MVP is complete:

- Member 1: Backend development.
- Member 2: Frontend development.
- Member 3: Security analysis and threat intelligence.
- Member 4: Testing and documentation.

Each member should make genuine commits corresponding to their actual contributions.

---

# 4. Priority Hierarchy

If development time becomes limited, follow this order.

## P0 — Must Complete

- URL validation.
- URL parsing.
- Static warning detection.
- Heuristic risk scoring.
- Explanation engine.
- FastAPI endpoint.
- React dashboard.
- End-to-end demonstration.

## P1 — Important

- Threat intelligence integration.
- Unit tests.
- Error handling.
- Responsive design.
- README.

## P2 — Optional

- Advanced domain intelligence.
- Additional threat feeds.
- Detailed analysis history.
- Exportable reports.
- Browser extension.

Never sacrifice P0 features to implement P1 or P2 features.

---

# 5. Global Acceptance Criteria

The project is complete when:

- Users can submit URLs through the interface.
- The backend validates and parses URLs.
- Multiple suspicious characteristics are examined.
- The tool generates a heuristic warning score.
- The tool explains each detected warning.
- Safe browsing recommendations are displayed.
- External reputation status is communicated accurately.
- Both demonstration scenarios work.
- Invalid input is handled safely.
- The application does not automatically visit submitted URLs.
- The project has usable documentation.
- No guarantee of phishing detection is made.

---

# 6. Estimated Time Allocation

| Phase | Time |
|---|---:|
| Phase 0 — Inspection | 5 min |
| Phase 1 — Backend | 25 min |
| Phase 2 — Scoring | 10 min |
| Phase 3 — Threat Intelligence | 10 min |
| Phase 4 — Frontend | 25 min |
| Phase 5 — Integration Testing | 15 min |
| Phase 6 — Security Review | 10 min |
| Phase 7 — Documentation | 10 min |
| Phase 8 — GitHub | 5 min |
| **Total** | **115 min** |

The remaining 5 minutes are reserved for unexpected issues.

---

# 7. Development Philosophy

The application must be developed incrementally.

For every phase:

1. Inspect the existing implementation.
2. Understand the requirements.
3. Implement only the assigned phase.
4. Run relevant tests.
5. Inspect the actual output.
6. Fix issues before proceeding.
7. Update documentation when necessary.
8. Preserve all working functionality from previous phases.

Do not blindly rewrite existing code.

Do not introduce unnecessary architectural complexity.

Do not mark a phase complete without verification.

**Final objective:** Deliver a working, explainable, security-conscious Phishing URL Awareness Checker that identifies common URL warning signs and helps users make informed browsing decisions without claiming guaranteed detection.