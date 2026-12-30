# SentinelAI — AI-Powered Zero-Trust Cybersecurity System

An integrated full-stack SOC platform that combines **Network Monitoring**, **Dual-Model ML Threat Detection** (Random Forest + Isolation Forest), **Zero-Trust Risk Scoring**, **Evidence-Grounded AI Threat Investigation**, and **Simulated Incident Response**.

```
Network Monitoring → Threat Detection → Zero-Trust Risk Assessment → AI Investigation → Simulated Response
```

## Repository Structure

```
├── frontend/                  # Person 1 — React + Vite + Tailwind CSS + Recharts
│   └── src/
│       ├── components/        # Layout shell, badges, stat cards, reusable UI
│       ├── pages/             # 5 SOC pages (Overview, Monitoring, Threats, Investigation, Response)
│       └── services/          # REST API client
├── backend/                   # Person 2 — FastAPI + SQLite + Risk Engine + Simulator
│   ├── main.py                # Entry point & initial baseline seeding
│   ├── routes/api.py          # Complete REST API under /api
│   ├── services/              # Zero-Trust Risk Engine & attack scenario simulator
│   └── database/db.py         # SQLite schema & audit logging
├── ml_model/                  # Person 3 — Scikit-learn + AI Threat Investigator
│   ├── features.py            # Canonical CIC-IDS2017-aligned feature schema
│   ├── generate_data.py       # Synthetic CIC-IDS2017-style traffic generator
│   ├── preprocessing.py       # Handles both synthetic and real CIC-IDS2017 CSVs
│   ├── train.py               # Trains Random Forest + Isolation Forest & saves model.pkl
│   ├── predict.py             # Reusable prediction + explainable deviation engine
│   └── investigator.py        # Evidence-grounded local AI + optional Gemini API plug-in
└── docs/
    ├── ARCHITECTURE.md        # System diagram & 3-developer Git workflow
    └── API_CONTRACTS.md       # REST endpoints & ML I/O schema
```

## Quickstart (Windows PowerShell)

### 1. Train ML models (already pre-trained in this workspace)
```powershell
python -m ml_model.train
```
To train on **real CIC-IDS2017 CSV files**, place your CSV file inside `ml_model/data/` (or pass `--data-path path\to\cic.csv`) and rerun `python -m ml_model.train`.

### 2. Run the FastAPI backend
```powershell
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```
API docs are available at `http://127.0.0.1:8000/docs`.

### 3. Run the React dashboard (in a second terminal)
```powershell
npm run dev --prefix frontend
```
Open `http://localhost:5173`.

### Optional: Enable Single-Server Mode
After running `npm run build --prefix frontend`, FastAPI automatically serves the compiled React dashboard directly from `http://127.0.0.1:8000`.

### Optional: Enable Gemini API for Module 4 (AI Threat Investigator)
By default, Module 4 runs a transparent, deterministic **Local Evidence Engine** grounded strictly in ML telemetry and risk factors. To enable live Gemini explanations:
```powershell
$env:GEMINI_API_KEY="your-gemini-api-key"
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```

## Important Safety Note
All containment actions (**Quarantine Device**, **Block IP**, **Restrict Session**) are **simulated** inside SQLite for hackathon demonstration purposes and never modify real OS or network firewall rules.
