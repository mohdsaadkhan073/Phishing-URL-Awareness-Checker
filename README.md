# Phishing URL Awareness Checker

## Problem Statement

Create a tool that examines a URL for simple warning signs, explains potential risks, and encourages safe browsing. It must not claim guaranteed detection.

## Project Purpose

Phishing URL Awareness Checker is an explainable cybersecurity awareness web application. It is designed to inspect user-submitted URLs statically (without automatically visiting or executing them), highlight common suspicious characteristics, compute a transparent heuristic warning score, optionally consult external threat intelligence when configured, and provide practical safe-browsing precautions.

The application communicates uncertainty honestly and never claims guaranteed phishing detection or absolute website safety.

## Approved Technology Stack

- **Frontend:** React.js + Vite (JavaScript, CSS)
- **Backend:** Python + FastAPI + Pydantic + Uvicorn
- **Static Analysis:** `urllib.parse`, Python regular expressions, `tldextract` (configured with local/bundled Public Suffix List data)
- **Optional Threat Intelligence:** VirusTotal API
- **Testing:** `pytest`, `httpx`

## Current Development Status

**Phase 0 — Repository Initialization and Development Environment Setup**

- Repository directory structure, `.gitignore`, isolated Python virtual environment (`backend/.venv/`), minimal FastAPI verification endpoint (`GET /api/health`), and Vite React frontend scaffold are initialized.
- Core URL parsing, static detection rules, risk scoring, explanation engine, threat intelligence integration, and the user dashboard are **not yet implemented** and are scheduled for subsequent phases.

## Planned Development Phases

1. **Phase 0:** Repository Inspection and Development Environment Setup *(Current)*
2. **Phase 1:** Backend Foundation and URL Analysis Engine
3. **Phase 2:** Risk Scoring and Explanation Engine
4. **Phase 3:** Threat Intelligence Integration
5. **Phase 4:** React Frontend and Dashboard
6. **Phase 5:** Integration and End-to-End Testing
7. **Phase 6:** Security Review and Refinement
8. **Phase 7:** Documentation and Hackathon Presentation
9. **Phase 8:** GitHub and Final Delivery
