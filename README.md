# Phishing URL Awareness Checker

## Problem Statement

Create a tool that examines a URL for simple warning signs, explains potential risks, and encourages safe browsing. It must not claim guaranteed detection.

## Project Purpose

Phishing URL Awareness Checker is an explainable cybersecurity awareness web application. It is designed to inspect user-submitted URLs statically (without automatically visiting or executing them), highlight common suspicious characteristics, compute a transparent heuristic warning score, optionally consult external threat intelligence when configured, and provide practical safe-browsing precautions.

The application communicates uncertainty honestly and never claims guaranteed phishing detection or absolute website safety.

## Approved Technology Stack

- **Frontend:** React.js + Vite (JavaScript, CSS, `lucide-react`)
- **Backend:** Python + FastAPI + Pydantic + Uvicorn
- **Static Analysis:** `urllib.parse`, Python regular expressions, `tldextract` (configured with local/bundled Public Suffix List data)
- **Optional ML Advisory:** Scikit-learn `HistGradientBoostingClassifier` on 34 lexical URL features
- **Optional Threat Intelligence:** VirusTotal API v3 (opt-in existing report lookup only)
- **Testing:** `pytest`, `httpx`, `vitest`, `@testing-library/react`

## Running Locally

### Backend (FastAPI)

```powershell
.\backend\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Optional environment variable for VirusTotal reputation lookup (in `.env`, never commit):

- `VIRUSTOTAL_API_KEY`

### Frontend (React + Vite)

```powershell
Copy-Item frontend/.env.example frontend/.env
cd frontend
npm install
npm run dev
```

Required frontend environment variable (see `frontend/.env.example`; there is no hardcoded runtime fallback):

- `VITE_API_BASE_URL` (e.g., `http://127.0.0.1:8000`)

Verification commands in `frontend/`:

- `npm run lint` (`oxlint`)
- `npm test` (`vitest run`)
- `npm run build` (`vite build`)

## Current Development Status

**Phase 5 — Integration, Mock/Fallback Audit & End-to-End Testing (Complete)**

- **Phase 0–3 Backend:** Generalized URL parser, deterministic detection rules, correlation-aware risk scoring and explanation engine, offline ML advisory classifier, and opt-in VirusTotal v3 reputation lookup (`GET /api/health`, `POST /api/analyze`).
- **Phase 4–5 Frontend & Integration:** Obsidian Protocol React + Vite dashboard audited to remove runtime mocks/fallbacks and sample URL chips, requiring explicit `VITE_API_BASE_URL` configuration, and verified end-to-end against the real FastAPI backend using Chrome/Playwright automation.

## Planned Development Phases

1. **Phase 0:** Repository Inspection and Development Environment Setup *(Completed)*
2. **Phase 1 / 1.1 / 1.2:** Backend Foundation, URL Analysis Engine, Rule Audit & ML Advisory *(Completed)*
3. **Phase 2:** Risk Scoring and Explanation Engine *(Completed)*
4. **Phase 3:** Threat Intelligence Integration *(Completed)*
5. **Phase 4:** React Frontend and Dashboard *(Completed)*
6. **Phase 5:** Integration and End-to-End Testing *(Completed — awaiting Phase 5 review)*
7. **Phase 6:** Security Review and Refinement
8. **Phase 7:** Documentation and Hackathon Presentation
9. **Phase 8:** GitHub and Final Delivery
