"""SQLite persistence layer for SentinelAI."""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

if os.getenv("SENTINELAI_DB_PATH"):
    DB_PATH = Path(os.environ["SENTINELAI_DB_PATH"])
elif os.getenv("VERCEL"):
    DB_PATH = Path("/tmp/sentinelai.db")
else:
    DB_PATH = Path(__file__).resolve().parent / "sentinelai.db"


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def init_db() -> None:
    conn = get_connection()
    cur = conn.cursor()

    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS devices (
            id TEXT PRIMARY KEY,
            hostname TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            device_type TEXT NOT NULL,
            department TEXT NOT NULL,
            owner TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'online',
            trust_score INTEGER NOT NULL DEFAULT 94,
            baseline_bytes_out REAL NOT NULL DEFAULT 10.0,
            baseline_conn_freq REAL NOT NULL DEFAULT 18.0,
            last_seen TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS network_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            device_id TEXT NOT NULL,
            src_ip TEXT NOT NULL,
            dst_ip TEXT NOT NULL,
            dst_port INTEGER NOT NULL,
            protocol TEXT NOT NULL DEFAULT 'TCP',
            bytes_out REAL NOT NULL,
            bytes_in REAL NOT NULL,
            flow_duration REAL NOT NULL,
            total_fwd_packets INTEGER NOT NULL,
            total_bwd_packets INTEGER NOT NULL,
            unique_dst_ips INTEGER NOT NULL,
            failed_logins INTEGER NOT NULL,
            connection_freq REAL NOT NULL,
            external_ip_flag INTEGER NOT NULL,
            off_hours_flag INTEGER NOT NULL,
            prediction TEXT NOT NULL,
            attack_category TEXT NOT NULL,
            confidence REAL NOT NULL,
            anomaly_score REAL NOT NULL,
            is_anomaly INTEGER NOT NULL,
            risk_score INTEGER NOT NULL,
            severity TEXT NOT NULL,
            feature_deviations_json TEXT NOT NULL,
            detected_anomalies_json TEXT NOT NULL,
            scenario_tag TEXT,
            FOREIGN KEY (device_id) REFERENCES devices(id)
        );

        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id INTEGER,
            device_id TEXT NOT NULL,
            title TEXT NOT NULL,
            attack_category TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            risk_breakdown_json TEXT NOT NULL,
            severity TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'under_investigation',
            src_ip TEXT NOT NULL,
            dst_ip TEXT NOT NULL,
            detected_anomalies_json TEXT NOT NULL,
            recommended_action TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (event_id) REFERENCES network_events(id),
            FOREIGN KEY (device_id) REFERENCES devices(id)
        );

        CREATE TABLE IF NOT EXISTS investigations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id INTEGER NOT NULL,
            report_json TEXT NOT NULL,
            source TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (incident_id) REFERENCES incidents(id)
        );

        CREATE TABLE IF NOT EXISTS blocked_ips (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT NOT NULL UNIQUE,
            reason TEXT NOT NULL,
            incident_id INTEGER,
            blocked_by TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'active',
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS restricted_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT NOT NULL,
            user_name TEXT NOT NULL,
            reason TEXT NOT NULL,
            incident_id INTEGER,
            status TEXT NOT NULL DEFAULT 'active',
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            actor TEXT NOT NULL,
            action_type TEXT NOT NULL,
            target TEXT NOT NULL,
            details TEXT NOT NULL,
            incident_id INTEGER,
            severity TEXT NOT NULL DEFAULT 'Info'
        );

        CREATE TABLE IF NOT EXISTS agent_configs (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            role TEXT NOT NULL,
            instructions TEXT NOT NULL,
            permissions_json TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS app_settings (
            key TEXT PRIMARY KEY,
            value_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        """
    )
    now = datetime.now(timezone.utc).isoformat()
    default_agents = [
        (
            "network_analyst",
            "Network Analyst",
            "L1 Packet & Flow Telemetry Specialist",
            "Inspect source/destination IPs, ports, protocols, packet rates, and external egress indicators against known threat signatures.",
            json.dumps(["read:network_events", "read:devices", "flag:external_ip"]),
            1,
            now,
        ),
        (
            "behaviour_analyst",
            "Behaviour Analyst",
            "UEBA & Baseline Deviation Specialist",
            "Compare observed outbound transfer volumes, connection frequencies, off-hours activity, and failed logins against per-device baselines.",
            json.dumps(["read:device_baselines", "read:feature_deviations", "score:anomaly"]),
            1,
            now,
        ),
        (
            "coordinator",
            "Coordinator Agent",
            "Zero-Trust Synthesis & Response Lead",
            "Correlate Network and Behaviour findings, compute Zero-Trust risk confidence, and produce actionable containment recommendations.",
            json.dumps(["read:all_findings", "propose:containment", "write:investigations"]),
            1,
            now,
        ),
    ]
    cur.executemany(
        """
        INSERT OR IGNORE INTO agent_configs (id, name, role, instructions, permissions_json, enabled, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        default_agents,
    )

    default_settings = [
        (
            "profile",
            json.dumps({
                "name": "Lead SOC Analyst",
                "email": "soc-ops@defendly.local",
                "role": "Senior Security Engineer",
                "timezone": "UTC",
            }),
            now,
        ),
        (
            "notifications",
            json.dumps({
                "high_severity_alerts": True,
                "medium_severity_alerts": True,
                "quarantine_notifications": True,
                "digest_interval_mins": 15,
            }),
            now,
        ),
        (
            "monitoring",
            json.dumps({
                "high_risk_threshold": 71,
                "medium_risk_threshold": 31,
                "auto_investigate": True,
                "live_feed_interval_ms": 3500,
                "simulation_banner": True,
            }),
            now,
        ),
    ]
    cur.executemany(
        """
        INSERT OR IGNORE INTO app_settings (key, value_json, updated_at)
        VALUES (?, ?, ?)
        """,
        default_settings,
    )

    conn.commit()
    conn.close()


def _iso_ago(minutes: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()


def seed_devices() -> None:
    conn = get_connection()
    existing = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
    if existing > 0:
        conn.close()
        return

    devices = [
        ("Employee-PC-01", "emp-pc-01.corp.local", "10.0.2.11", "Workstation", "Engineering", "A. Sharma", "online", 96, 11.2, 19.0, _iso_ago(1)),
        ("Employee-PC-02", "emp-pc-02.corp.local", "10.0.2.12", "Workstation", "Product", "R. Nair", "online", 89, 9.4, 16.0, _iso_ago(2)),
        ("HR-Laptop-03", "hr-laptop-03.corp.local", "10.0.3.23", "Laptop", "Human Resources", "M. Kapoor", "online", 72, 7.8, 14.0, _iso_ago(3)),
        ("Employee-PC-04", "emp-pc-04.corp.local", "10.0.2.14", "Workstation", "Finance", "K. Menon", "online", 95, 10.5, 18.0, _iso_ago(1)),
        ("Employee-PC-05", "emp-pc-05.corp.local", "10.0.2.15", "Workstation", "Marketing", "S. Iyer", "online", 94, 8.9, 17.0, _iso_ago(2)),
        ("Employee-PC-07", "emp-pc-07.corp.local", "10.0.2.17", "Workstation", "Operations", "D. Verma", "online", 91, 12.1, 21.0, _iso_ago(4)),
        ("Finance-Srv-01", "fin-srv-01.corp.local", "10.0.1.10", "Server", "Finance", "IT-Ops", "online", 97, 22.0, 28.0, _iso_ago(1)),
        ("DB-Prod-02", "db-prod-02.corp.local", "10.0.1.20", "Database", "Platform", "DBA-Team", "online", 98, 28.5, 34.0, _iso_ago(1)),
        ("API-Gateway-01", "api-gw-01.corp.local", "10.0.0.5", "Gateway", "Infrastructure", "NetSec", "online", 93, 32.0, 42.0, _iso_ago(1)),
        ("Exec-Laptop-09", "exec-lt-09.corp.local", "10.0.4.19", "Laptop", "Executive", "P. Rao", "online", 95, 6.5, 12.0, _iso_ago(5)),
    ]

    conn.executemany(
        """
        INSERT INTO devices
        (id, hostname, ip_address, device_type, department, owner, status, trust_score, baseline_bytes_out, baseline_conn_freq, last_seen)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        devices,
    )
    conn.commit()
    conn.close()


def row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    d = dict(row)
    for key in list(d.keys()):
        if key.endswith("_json") and isinstance(d[key], str):
            clean_key = key[:-5]
            try:
                d[clean_key] = json.loads(d[key])
            except json.JSONDecodeError:
                d[clean_key] = None
            del d[key]
    return d


def log_audit(
    conn: sqlite3.Connection,
    actor: str,
    action_type: str,
    target: str,
    details: str,
    incident_id: int | None = None,
    severity: str = "Info",
) -> None:
    conn.execute(
        """
        INSERT INTO audit_logs (timestamp, actor, action_type, target, details, incident_id, severity)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (datetime.now(timezone.utc).isoformat(), actor, action_type, target, details, incident_id, severity),
    )
