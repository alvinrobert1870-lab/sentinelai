"""SentinelAI FastAPI entry point."""

from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import Lock

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from backend.database.db import DB_PATH, get_connection, init_db, log_audit, seed_devices
from backend.routes.api import process_and_store_event, router as api_router
from backend.services.simulator import build_scenario_event
from ml_model.predict import load_bundle

_init_lock = Lock()
_initialized = False


def ensure_initialized() -> None:
    """Idempotent startup initializer safe for both local uvicorn and serverless."""
    global _initialized
    if _initialized and DB_PATH.exists():
        return
    with _init_lock:
        if _initialized and DB_PATH.exists():
            return
        init_db()
        seed_devices()
        load_bundle()
        seed_initial_telemetry()
        _initialized = True


def seed_initial_telemetry() -> None:
    """Populate realistic baseline & initial alert events on a fresh database."""
    conn = get_connection()
    event_count = conn.execute("SELECT COUNT(*) FROM network_events").fetchone()[0]
    if event_count > 0:
        conn.close()
        return

    now = datetime.now(timezone.utc)
    seeded_plan = [
        (55, "normal_traffic", "Employee-PC-01"),
        (48, "normal_traffic", "Finance-Srv-01"),
        (42, "normal_traffic", "DB-Prod-02"),
        (36, "normal_traffic", "Employee-PC-05"),
        (30, "port_scan", "Employee-PC-07"),
        (25, "normal_traffic", "Exec-Laptop-09"),
        (20, "brute_force", "HR-Laptop-03"),
        (16, "normal_traffic", "Employee-PC-01"),
        (12, "botnet_beacon", "Employee-PC-02"),
        (8, "normal_traffic", "API-Gateway-01"),
        (4, "data_exfiltration", "Employee-PC-04"),
    ]
    for mins_ago, scenario, device_id in seeded_plan:
        ts = (now - timedelta(minutes=mins_ago)).isoformat()
        event_data = build_scenario_event(scenario, device_id)
        process_and_store_event(event_data, conn, timestamp_override=ts, auto_investigate=True)

    log_audit(
        conn,
        actor="SentinelAI-System",
        action_type="SYSTEM_BOOT",
        target="Cluster-SOC",
        details="Initialized Zero-Trust telemetry baseline with Random Forest + Isolation Forest engine.",
        severity="Info",
    )
    conn.commit()
    conn.close()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    ensure_initialized()
    yield


app = FastAPI(
    title="SentinelAI — AI-Powered Zero-Trust Cybersecurity API",
    description="Monitors network telemetry, detects threats with Random Forest + Isolation Forest, assesses Zero-Trust risk, generates evidence-grounded AI investigations, and executes simulated responses.",
    version="1.0.0",
    lifespan=lifespan,
)


@app.middleware("http")
async def _lazy_init_middleware(request: Request, call_next):
    if request.url.path.startswith("/api"):
        ensure_initialized()
    return await call_next(request)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(api_router)

# Optional static serving of built frontend for single-server demo deployments.
FRONTEND_DIST = Path(__file__).resolve().parent.parent / "frontend" / "dist"
if FRONTEND_DIST.exists():
    assets_dir = FRONTEND_DIST / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=assets_dir), name="assets")

    @app.get("/{full_path:path}")
    def serve_spa(full_path: str):
        candidate = FRONTEND_DIST / full_path
        if full_path and candidate.exists() and candidate.is_file():
            return FileResponse(candidate)
        return FileResponse(FRONTEND_DIST / "index.html")
