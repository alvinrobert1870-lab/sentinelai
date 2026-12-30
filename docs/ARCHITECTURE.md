# SentinelAI — System Architecture & Team Workflow

## End-to-End Pipeline

```mermaid
flowchart LR
    A["Frontend (React + Recharts)"] -->|HTTP/JSON REST| B["Backend (FastAPI)"]
    B -->|analyze_event| C["ML Engine (RF + Isolation Forest)"]
    C -->|Prediction, Anomaly, Deviations| B
    B --> D["Zero-Trust Risk Engine (0-100)"]
    D --> E["AI Investigator (Local / Gemini API)"]
    B <--> F[("SQLite DB (Events, Incidents, Audit)")]
    E -->|Structured Evidence Report| B
    B -->|Alerts, Explanations, Actions| A
```

## Five Dashboard Modules
1. **Overview Dashboard (`/`)** — Fleet KPIs, posture banner, risk/anomaly timeline, risk distribution, attack categories, quick scenario launcher.
2. **Live Network Monitoring (`/monitoring`)** — Device cards with trust meters, outbound/inbound chart, live simulated feed toggle, filterable flow stream.
3. **Threat Detection (`/threats`)** — Random Forest & Isolation Forest metrics, feature importances, confusion matrix, expandable explainable deviations, custom traffic tester modal.
4. **AI Investigation (`/investigation`)** — Incident selector, executive summary, scenario & Zero-Trust assessments, 5-factor risk breakdown bars, recommended containment buttons.
5. **Response Centre (`/response`)** — Simulated quarantine, IP blocking, session restriction, incident resolution, and immutable audit log.

## 3-Developer Git Branching Strategy
- `main` — Integrated, tested application.
- `frontend` — Person 1 working exclusively in `frontend/`.
- `backend` — Person 2 working exclusively in `backend/`.
- `ml-model` — Person 3 working exclusively in `ml_model/`.
