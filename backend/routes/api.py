"""SentinelAI REST API router connecting Frontend, Risk Engine, ML, Investigator, and SQLite."""

from __future__ import annotations

import json
import sqlite3
import time
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, File, HTTPException, Query, UploadFile
from pydantic import BaseModel, Field

from backend.database.db import get_connection, log_audit, row_to_dict
from backend.services.risk_engine import calculate_risk_score
from backend.services.simulator import SCENARIOS, build_scenario_event
from ml_model.investigator import generate_investigation_report, get_investigator_status
from ml_model.predict import analyze_event, get_model_metrics, validate_and_activate_bundle

router = APIRouter(prefix="/api", tags=["SentinelAI"])


class EventIngestPayload(BaseModel):
    device_id: str = "Employee-PC-04"
    src_ip: str | None = None
    dst_ip: str = "185.220.101.47"
    dst_port: int = Field(default=443, ge=1, le=65535)
    protocol: str = "TCP"
    flow_duration: float = Field(default=12.0, gt=0)
    total_fwd_packets: int = Field(default=150, ge=0)
    total_bwd_packets: int = Field(default=140, ge=0)
    total_bytes_out: float = Field(default=12.0, ge=0)
    total_bytes_in: float = Field(default=18.0, ge=0)
    unique_dst_ips: int = Field(default=4, ge=1)
    failed_logins: int = Field(default=0, ge=0)
    connection_freq: float = Field(default=18.0, ge=0)
    external_ip_flag: int = Field(default=0, ge=0, le=1)
    off_hours_flag: int = Field(default=0, ge=0, le=1)
    scenario_tag: str | None = "manual_ingest"


class SimulatePayload(BaseModel):
    scenario: str = "data_exfiltration"
    device_id: str | None = None


class QuarantinePayload(BaseModel):
    device_id: str
    incident_id: int | None = None
    release: bool = False
    reason: str | None = None


class BlockIpPayload(BaseModel):
    ip_address: str
    incident_id: int | None = None
    unblock: bool = False
    reason: str | None = None


class RestrictSessionPayload(BaseModel):
    device_id: str
    incident_id: int | None = None
    reason: str | None = None


class ResolveIncidentPayload(BaseModel):
    incident_id: int
    status: str = "resolved"
    note: str | None = None


def process_and_store_event(
    event_data: dict[str, Any],
    conn: sqlite3.Connection,
    timestamp_override: str | None = None,
    auto_investigate: bool = True,
) -> dict[str, Any]:
    """Run full pipeline: Device lookup -> ML -> Risk Engine -> Incident -> AI Investigation -> DB."""
    device_row = conn.execute("SELECT * FROM devices WHERE id = ?", (event_data["device_id"],)).fetchone()
    if not device_row:
        raise HTTPException(status_code=404, detail=f"Device '{event_data['device_id']}' not found.")

    device = dict(device_row)
    src_ip = event_data.get("src_ip") or device["ip_address"]
    ts = timestamp_override or datetime.now(timezone.utc).isoformat()

    # Count correlated suspicious alerts in DB for this device or dst_ip.
    corr_count = conn.execute(
        """
        SELECT COUNT(*) FROM network_events
        WHERE (device_id = ? OR dst_ip = ?) AND prediction != 'Benign'
        """,
        (device["id"], event_data["dst_ip"]),
    ).fetchone()[0]

    # Step 1: ML analysis (Random Forest + Isolation Forest)
    ml_result = analyze_event(event_data)

    # Step 2: Zero-Trust Risk Assessment
    risk = calculate_risk_score(
        event=event_data,
        ml_result=ml_result,
        baseline_bytes_out=float(device["baseline_bytes_out"]),
        correlated_alerts_count=int(corr_count),
    )

    # Step 3: Persist network event
    cur = conn.execute(
        """
        INSERT INTO network_events (
            timestamp, device_id, src_ip, dst_ip, dst_port, protocol,
            bytes_out, bytes_in, flow_duration, total_fwd_packets, total_bwd_packets,
            unique_dst_ips, failed_logins, connection_freq, external_ip_flag, off_hours_flag,
            prediction, attack_category, confidence, anomaly_score, is_anomaly,
            risk_score, severity, feature_deviations_json, detected_anomalies_json, scenario_tag
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            ts,
            device["id"],
            src_ip,
            event_data["dst_ip"],
            int(event_data["dst_port"]),
            event_data.get("protocol", "TCP"),
            float(event_data["total_bytes_out"]),
            float(event_data["total_bytes_in"]),
            float(event_data["flow_duration"]),
            int(event_data["total_fwd_packets"]),
            int(event_data["total_bwd_packets"]),
            int(event_data["unique_dst_ips"]),
            int(event_data["failed_logins"]),
            float(event_data["connection_freq"]),
            int(event_data["external_ip_flag"]),
            int(event_data["off_hours_flag"]),
            ml_result["prediction"],
            ml_result["attack_category"],
            float(ml_result["confidence"]),
            float(ml_result["anomaly_score"]),
            1 if ml_result["is_anomaly"] else 0,
            int(risk["risk_score"]),
            risk["severity"],
            json.dumps(ml_result["feature_deviations"]),
            json.dumps(ml_result["detected_anomalies"]),
            event_data.get("scenario_tag"),
        ),
    )
    event_id = cur.lastrowid

    # Update device trust score & last seen (keep quarantined/restricted status intact).
    new_trust = min(device["trust_score"], risk["trust_score"]) if risk["risk_score"] >= 31 else max(
        device["trust_score"], min(98, device["trust_score"] + 1)
    )
    conn.execute(
        "UPDATE devices SET trust_score = ?, last_seen = ? WHERE id = ?",
        (new_trust if device["status"] != "quarantined" else min(device["trust_score"], 15), ts, device["id"]),
    )

    incident_out = None
    investigation_out = None

    # Step 4: Create Security Incident for Medium/High risk or Malicious events.
    if risk["risk_score"] >= 31 or ml_result["prediction"] == "Malicious":
        title = f"Possible {ml_result['attack_category']} on {device['id']}"
        inc_cur = conn.execute(
            """
            INSERT INTO incidents (
                event_id, device_id, title, attack_category, risk_score, risk_breakdown_json,
                severity, status, src_ip, dst_ip, detected_anomalies_json, recommended_action,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                device["id"],
                title,
                ml_result["attack_category"],
                int(risk["risk_score"]),
                json.dumps(risk),
                risk["severity"],
                "under_investigation",
                src_ip,
                event_data["dst_ip"],
                json.dumps(ml_result["detected_anomalies"]),
                risk["recommendation"],
                ts,
                ts,
            ),
        )
        incident_id = inc_cur.lastrowid

        log_audit(
            conn,
            actor="SentinelAI-Engine",
            action_type="INCIDENT_CREATED",
            target=device["id"],
            details=f"Detected {ml_result['attack_category']} (Risk {risk['risk_score']}/100, {risk['severity']}).",
            incident_id=incident_id,
            severity=risk["severity"],
        )

        # Step 5: Generate evidence-grounded AI Investigation report.
        if auto_investigate:
            inv_context = {
                "incident_id": incident_id,
                "device_id": device["id"],
                "src_ip": src_ip,
                "dst_ip": event_data["dst_ip"],
                "dst_port": int(event_data["dst_port"]),
                "attack_category": ml_result["attack_category"],
                "prediction": ml_result["prediction"],
                "confidence": ml_result["confidence"],
                "anomaly_score": ml_result["anomaly_score"],
                "risk_score": risk["risk_score"],
                "severity": risk["severity"],
                "external_ip_flag": int(event_data["external_ip_flag"]),
                "detected_anomalies": ml_result["detected_anomalies"],
                "feature_deviations": ml_result["feature_deviations"],
                "correlated_alerts_count": int(corr_count) + 1,
                "device_baseline_bytes_out_mb": device["baseline_bytes_out"],
                "observed_bytes_out_mb": event_data["total_bytes_out"],
                "failed_logins": int(event_data["failed_logins"]),
            }
            report = generate_investigation_report(inv_context)
            conn.execute(
                """
                INSERT INTO investigations (incident_id, report_json, source, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (incident_id, json.dumps(report), report["source"], ts),
            )
            investigation_out = report

        incident_row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        incident_out = row_to_dict(incident_row)

    event_row = conn.execute("SELECT * FROM network_events WHERE id = ?", (event_id,)).fetchone()
    return {
        "event": row_to_dict(event_row),
        "ml_result": ml_result,
        "risk": risk,
        "incident": incident_out,
        "investigation": investigation_out,
    }


@router.get("/health")
def health_check():
    conn = get_connection()
    device_count = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
    event_count = conn.execute("SELECT COUNT(*) FROM network_events").fetchone()[0]
    incident_count = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
    conn.close()
    metrics = get_model_metrics()
    return {
        "status": "healthy",
        "database": "connected",
        "devices": device_count,
        "events": event_count,
        "incidents": incident_count,
        "ml_model": {
            "version": metrics.get("model_version"),
            "accuracy": metrics.get("random_forest", {}).get("accuracy"),
            "dataset_type": metrics.get("dataset_type"),
        },
        "investigator": get_investigator_status(),
    }


@router.get("/scenarios")
def list_scenarios():
    return {"scenarios": [{"id": key, **val} for key, val in SCENARIOS.items()]}


@router.get("/dashboard/overview")
def dashboard_overview():
    conn = get_connection()
    total_devices = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
    quarantined = conn.execute("SELECT COUNT(*) FROM devices WHERE status = 'quarantined'").fetchone()[0]
    restricted = conn.execute("SELECT COUNT(*) FROM devices WHERE status = 'restricted'").fetchone()[0]
    avg_trust = conn.execute("SELECT AVG(trust_score) FROM devices").fetchone()[0] or 100.0

    total_events = conn.execute("SELECT COUNT(*) FROM network_events").fetchone()[0]
    normal_events = conn.execute("SELECT COUNT(*) FROM network_events WHERE prediction = 'Benign'").fetchone()[0]
    suspicious_events = total_events - normal_events

    active_threats = conn.execute(
        "SELECT COUNT(*) FROM incidents WHERE status IN ('open', 'under_investigation')"
    ).fetchone()[0]
    high_risk_active = conn.execute(
        "SELECT COUNT(*) FROM incidents WHERE status IN ('open', 'under_investigation') AND severity = 'High'"
    ).fetchone()[0]

    # Risk distribution across all events
    risk_rows = conn.execute("SELECT severity, COUNT(*) as count FROM network_events GROUP BY severity").fetchall()
    risk_map = {"Low": 0, "Medium": 0, "High": 0}
    for r in risk_rows:
        risk_map[r["severity"]] = int(r["count"])

    # Attack category distribution (excluding benign)
    cat_rows = conn.execute(
        """
        SELECT attack_category, COUNT(*) as count
        FROM network_events
        WHERE attack_category != 'BENIGN'
        GROUP BY attack_category
        ORDER BY count DESC
        """
    ).fetchall()
    attack_categories = [{"category": r["attack_category"], "count": int(r["count"])} for r in cat_rows]

    # Recent timeline (last 20 events ordered oldest -> newest)
    tl_rows = conn.execute(
        """
        SELECT id, timestamp, device_id, bytes_out, bytes_in, risk_score, anomaly_score, prediction
        FROM network_events
        ORDER BY id DESC
        LIMIT 20
        """
    ).fetchall()
    timeline = [dict(r) for r in reversed(tl_rows)]

    # Recent incidents
    inc_rows = conn.execute("SELECT * FROM incidents ORDER BY id DESC LIMIT 6").fetchall()
    recent_incidents = [row_to_dict(r) for r in inc_rows]

    blocked_ips = conn.execute("SELECT COUNT(*) FROM blocked_ips WHERE status = 'active'").fetchone()[0]
    conn.close()

    if high_risk_active >= 2:
        posture = {"status": "Critical", "label": "Active High-Risk Threats Detected"}
    elif high_risk_active == 1 or active_threats >= 2:
        posture = {"status": "Elevated", "label": "Zero-Trust Containment Recommended"}
    elif active_threats == 1:
        posture = {"status": "Guarded", "label": "Active Incident Under Investigation"}
    else:
        posture = {"status": "Healthy", "label": "All Systems Within Normal Baseline"}

    return {
        "posture": posture,
        "kpis": {
            "total_devices": total_devices,
            "quarantined_devices": quarantined,
            "restricted_devices": restricted,
            "avg_trust_score": round(float(avg_trust), 1),
            "active_threats": active_threats,
            "high_risk_active": high_risk_active,
            "normal_events": normal_events,
            "suspicious_events": suspicious_events,
            "total_events": total_events,
            "blocked_ips": blocked_ips,
        },
        "risk_distribution": [
            {"name": "Low Risk", "value": risk_map["Low"], "severity": "Low"},
            {"name": "Medium Risk", "value": risk_map["Medium"], "severity": "Medium"},
            {"name": "High Risk", "value": risk_map["High"], "severity": "High"},
        ],
        "attack_categories": attack_categories,
        "timeline": timeline,
        "recent_incidents": recent_incidents,
        "investigator": get_investigator_status(),
    }


@router.get("/devices")
def list_devices():
    conn = get_connection()
    rows = conn.execute("SELECT * FROM devices ORDER BY trust_score ASC, id ASC").fetchall()
    devices = []
    for r in rows:
        d = dict(r)
        stats = conn.execute(
            """
            SELECT COUNT(*) as total_events,
                   SUM(CASE WHEN prediction != 'Benign' THEN 1 ELSE 0 END) as alert_count,
                   COALESCE(SUM(bytes_out), 0) as total_bytes_out,
                   COALESCE(SUM(bytes_in), 0) as total_bytes_in
            FROM network_events WHERE device_id = ?
            """,
            (d["id"],),
        ).fetchone()
        d["total_events"] = int(stats["total_events"] or 0)
        d["alert_count"] = int(stats["alert_count"] or 0)
        d["total_bytes_out"] = round(float(stats["total_bytes_out"] or 0), 1)
        d["total_bytes_in"] = round(float(stats["total_bytes_in"] or 0), 1)
        devices.append(d)
    conn.close()
    return {"devices": devices}


@router.get("/devices/{device_id}")
def get_device(device_id: str):
    conn = get_connection()
    device = conn.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()
    if not device:
        conn.close()
        raise HTTPException(status_code=404, detail="Device not found")
    events = conn.execute(
        "SELECT * FROM network_events WHERE device_id = ? ORDER BY id DESC LIMIT 20", (device_id,)
    ).fetchall()
    incidents = conn.execute(
        "SELECT * FROM incidents WHERE device_id = ? ORDER BY id DESC LIMIT 10", (device_id,)
    ).fetchall()
    conn.close()
    return {
        "device": dict(device),
        "events": [row_to_dict(e) for e in events],
        "incidents": [row_to_dict(i) for i in incidents],
    }


@router.get("/events")
def list_events(
    limit: int = Query(default=40, ge=1, le=200),
    device_id: str | None = None,
    prediction: str | None = None,
    severity: str | None = None,
):
    conn = get_connection()
    clauses = []
    params: list[Any] = []
    if device_id:
        clauses.append("device_id = ?")
        params.append(device_id)
    if prediction:
        clauses.append("prediction = ?")
        params.append(prediction)
    if severity:
        clauses.append("severity = ?")
        params.append(severity)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    rows = conn.execute(
        f"SELECT * FROM network_events {where_sql} ORDER BY id DESC LIMIT ?", (*params, limit)
    ).fetchall()
    conn.close()
    return {"events": [row_to_dict(r) for r in rows]}


@router.post("/events/ingest")
def ingest_event(payload: EventIngestPayload):
    conn = get_connection()
    result = process_and_store_event(payload.model_dump(), conn)
    conn.commit()
    conn.close()
    return result


@router.post("/simulate")
def simulate_scenario(payload: SimulatePayload):
    if payload.scenario not in SCENARIOS:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown scenario '{payload.scenario}'. Valid options: {list(SCENARIOS.keys())}",
        )
    event_data = build_scenario_event(payload.scenario, payload.device_id)
    conn = get_connection()
    result = process_and_store_event(event_data, conn)
    conn.commit()
    conn.close()
    return {"scenario": payload.scenario, **result}


@router.get("/ml/metrics")
def ml_metrics():
    return get_model_metrics()


@router.get("/threats")
def threat_detection_summary():
    conn = get_connection()
    events = conn.execute("SELECT * FROM network_events ORDER BY id DESC LIMIT 60").fetchall()
    cat_rows = conn.execute(
        """
        SELECT attack_category, COUNT(*) as count, AVG(anomaly_score) as avg_anomaly, AVG(risk_score) as avg_risk
        FROM network_events
        GROUP BY attack_category
        ORDER BY count DESC
        """
    ).fetchall()
    susp_devices = conn.execute(
        """
        SELECT d.id, d.department, d.ip_address, d.status, d.trust_score,
               COUNT(e.id) as alert_count,
               MAX(e.risk_score) as max_risk,
               MAX(e.anomaly_score) as max_anomaly
        FROM devices d
        JOIN network_events e ON d.id = e.device_id
        WHERE e.prediction != 'Benign'
        GROUP BY d.id
        ORDER BY max_risk DESC
        """
    ).fetchall()
    conn.close()

    return {
        "metrics": get_model_metrics(),
        "categories": [
            {
                "category": r["attack_category"],
                "count": int(r["count"]),
                "avg_anomaly": round(float(r["avg_anomaly"] or 0), 1),
                "avg_risk": round(float(r["avg_risk"] or 0), 1),
            }
            for r in cat_rows
        ],
        "suspicious_devices": [dict(r) for r in susp_devices],
        "detections": [row_to_dict(e) for e in events],
    }


@router.get("/incidents")
def list_incidents(status: str | None = None):
    conn = get_connection()
    if status:
        rows = conn.execute("SELECT * FROM incidents WHERE status = ? ORDER BY risk_score DESC, id DESC", (status,)).fetchall()
    else:
        rows = conn.execute("SELECT * FROM incidents ORDER BY id DESC").fetchall()

    results = []
    for r in rows:
        inc = row_to_dict(r)
        inv = conn.execute(
            "SELECT report_json, source, created_at FROM investigations WHERE incident_id = ? ORDER BY id DESC LIMIT 1",
            (inc["id"],),
        ).fetchone()
        inc["latest_investigation"] = json.loads(inv["report_json"]) if inv else None
        dev = conn.execute("SELECT status, trust_score, department FROM devices WHERE id = ?", (inc["device_id"],)).fetchone()
        inc["device_status"] = dev["status"] if dev else "unknown"
        inc["device_trust_score"] = dev["trust_score"] if dev else None
        inc["device_department"] = dev["department"] if dev else None
        results.append(inc)
    conn.close()
    return {"incidents": results}


@router.get("/incidents/{incident_id}")
def get_incident(incident_id: int):
    conn = get_connection()
    inc_row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    if not inc_row:
        conn.close()
        raise HTTPException(status_code=404, detail="Incident not found")
    inc = row_to_dict(inc_row)
    ev_row = conn.execute("SELECT * FROM network_events WHERE id = ?", (inc["event_id"],)).fetchone()
    dev_row = conn.execute("SELECT * FROM devices WHERE id = ?", (inc["device_id"],)).fetchone()
    inv_row = conn.execute(
        "SELECT report_json, source, created_at FROM investigations WHERE incident_id = ? ORDER BY id DESC LIMIT 1",
        (incident_id,),
    ).fetchone()
    conn.close()
    return {
        "incident": inc,
        "event": row_to_dict(ev_row),
        "device": dict(dev_row) if dev_row else None,
        "investigation": json.loads(inv_row["report_json"]) if inv_row else None,
    }


@router.post("/incidents/{incident_id}/investigate")
def investigate_incident(incident_id: int):
    conn = get_connection()
    inc_row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    if not inc_row:
        conn.close()
        raise HTTPException(status_code=404, detail="Incident not found")
    inc = row_to_dict(inc_row)
    ev_row = conn.execute("SELECT * FROM network_events WHERE id = ?", (inc["event_id"],)).fetchone()
    ev = row_to_dict(ev_row) if ev_row else {}
    dev_row = conn.execute("SELECT * FROM devices WHERE id = ?", (inc["device_id"],)).fetchone()
    dev = dict(dev_row) if dev_row else {}

    corr_count = conn.execute(
        "SELECT COUNT(*) FROM network_events WHERE (device_id = ? OR dst_ip = ?) AND prediction != 'Benign'",
        (inc["device_id"], inc["dst_ip"]),
    ).fetchone()[0]

    context = {
        "incident_id": incident_id,
        "device_id": inc["device_id"],
        "src_ip": inc["src_ip"],
        "dst_ip": inc["dst_ip"],
        "dst_port": ev.get("dst_port", 443),
        "attack_category": inc["attack_category"],
        "prediction": ev.get("prediction", "Suspicious"),
        "confidence": ev.get("confidence", 0.0),
        "anomaly_score": ev.get("anomaly_score", 0.0),
        "risk_score": inc["risk_score"],
        "severity": inc["severity"],
        "external_ip_flag": ev.get("external_ip_flag", 0),
        "detected_anomalies": inc.get("detected_anomalies") or [],
        "feature_deviations": ev.get("feature_deviations") or [],
        "correlated_alerts_count": int(corr_count),
        "device_baseline_bytes_out_mb": dev.get("baseline_bytes_out", 10.0),
        "observed_bytes_out_mb": ev.get("bytes_out", 0.0),
        "failed_logins": ev.get("failed_logins", 0),
    }

    report = generate_investigation_report(context)
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "INSERT INTO investigations (incident_id, report_json, source, created_at) VALUES (?, ?, ?, ?)",
        (incident_id, json.dumps(report), report["source"], now),
    )
    log_audit(
        conn,
        actor="AI-Investigator",
        action_type="INVESTIGATION_GENERATED",
        target=inc["device_id"],
        details=f"Report generated via {report['source']} for incident #{incident_id}.",
        incident_id=incident_id,
        severity="Info",
    )
    conn.commit()
    conn.close()
    return {"incident_id": incident_id, "investigation": report}


@router.get("/investigations")
def list_investigations():
    conn = get_connection()
    rows = conn.execute(
        """
        SELECT inv.id, inv.incident_id, inv.report_json, inv.source, inv.created_at,
               inc.device_id, inc.attack_category, inc.risk_score, inc.severity, inc.status
        FROM investigations inv
        JOIN incidents inc ON inv.incident_id = inc.id
        ORDER BY inv.id DESC
        LIMIT 30
        """
    ).fetchall()
    conn.close()
    items = []
    for r in rows:
        d = dict(r)
        d["report"] = json.loads(d.pop("report_json"))
        items.append(d)
    return {"investigations": items}


@router.post("/response/quarantine")
def quarantine_device(payload: QuarantinePayload):
    conn = get_connection()
    dev = conn.execute("SELECT * FROM devices WHERE id = ?", (payload.device_id,)).fetchone()
    if not dev:
        conn.close()
        raise HTTPException(status_code=404, detail="Device not found")

    now = datetime.now(timezone.utc).isoformat()
    if payload.release:
        conn.execute("UPDATE devices SET status = 'online', trust_score = 78, last_seen = ? WHERE id = ?", (now, payload.device_id))
        log_audit(
            conn,
            actor="SOC-Analyst",
            action_type="DEVICE_RELEASED",
            target=payload.device_id,
            details=payload.reason or f"Released {payload.device_id} from simulated quarantine.",
            incident_id=payload.incident_id,
            severity="Info",
        )
        new_status = "online"
    else:
        conn.execute("UPDATE devices SET status = 'quarantined', trust_score = 12, last_seen = ? WHERE id = ?", (now, payload.device_id))
        if payload.incident_id:
            conn.execute(
                "UPDATE incidents SET status = 'contained', updated_at = ? WHERE id = ?",
                (now, payload.incident_id),
            )
        log_audit(
            conn,
            actor="SOC-Analyst",
            action_type="DEVICE_QUARANTINED",
            target=payload.device_id,
            details=payload.reason or f"Simulated network isolation applied to {payload.device_id}.",
            incident_id=payload.incident_id,
            severity="High",
        )
        new_status = "quarantined"

    conn.commit()
    conn.close()
    return {"device_id": payload.device_id, "status": new_status, "simulated": True}


@router.post("/response/block-ip")
def block_ip(payload: BlockIpPayload):
    conn = get_connection()
    now = datetime.now(timezone.utc).isoformat()
    if payload.unblock:
        conn.execute("UPDATE blocked_ips SET status = 'removed' WHERE ip_address = ?", (payload.ip_address,))
        log_audit(
            conn,
            actor="SOC-Analyst",
            action_type="IP_UNBLOCKED",
            target=payload.ip_address,
            details=payload.reason or f"Removed {payload.ip_address} from simulated firewall blocklist.",
            incident_id=payload.incident_id,
            severity="Info",
        )
        new_status = "removed"
    else:
        conn.execute(
            """
            INSERT INTO blocked_ips (ip_address, reason, incident_id, blocked_by, status, created_at)
            VALUES (?, ?, ?, 'SOC-Analyst', 'active', ?)
            ON CONFLICT(ip_address) DO UPDATE SET status = 'active', reason = excluded.reason, created_at = excluded.created_at
            """,
            (
                payload.ip_address,
                payload.reason or "Suspicious outbound/malicious activity detected by SentinelAI.",
                payload.incident_id,
                now,
            ),
        )
        if payload.incident_id:
            conn.execute("UPDATE incidents SET status = 'contained', updated_at = ? WHERE id = ?", (now, payload.incident_id))
        log_audit(
            conn,
            actor="SOC-Analyst",
            action_type="IP_BLOCKED",
            target=payload.ip_address,
            details=payload.reason or f"Simulated firewall rule blocked traffic to/from {payload.ip_address}.",
            incident_id=payload.incident_id,
            severity="High",
        )
        new_status = "active"

    conn.commit()
    conn.close()
    return {"ip_address": payload.ip_address, "status": new_status, "simulated": True}


@router.post("/response/restrict-session")
def restrict_session(payload: RestrictSessionPayload):
    conn = get_connection()
    dev = conn.execute("SELECT * FROM devices WHERE id = ?", (payload.device_id,)).fetchone()
    if not dev:
        conn.close()
        raise HTTPException(status_code=404, detail="Device not found")
    now = datetime.now(timezone.utc).isoformat()
    conn.execute("UPDATE devices SET status = 'restricted', last_seen = ? WHERE id = ?", (now, payload.device_id))
    conn.execute(
        """
        INSERT INTO restricted_sessions (device_id, user_name, reason, incident_id, status, created_at)
        VALUES (?, ?, ?, ?, 'active', ?)
        """,
        (
            payload.device_id,
            dev["owner"],
            payload.reason or "Zero-Trust step-up verification enforced due to anomalous behaviour.",
            payload.incident_id,
            now,
        ),
    )
    if payload.incident_id:
        conn.execute(
            "UPDATE incidents SET status = 'under_investigation', updated_at = ? WHERE id = ?",
            (now, payload.incident_id),
        )
    log_audit(
        conn,
        actor="SOC-Analyst",
        action_type="SESSION_RESTRICTED",
        target=f"{payload.device_id} ({dev['owner']})",
        details=payload.reason or "Restricted active user session in simulation.",
        incident_id=payload.incident_id,
        severity="Medium",
    )
    conn.commit()
    conn.close()
    return {"device_id": payload.device_id, "user_name": dev["owner"], "status": "restricted", "simulated": True}


@router.post("/response/resolve-incident")
def resolve_incident(payload: ResolveIncidentPayload):
    conn = get_connection()
    inc = conn.execute("SELECT * FROM incidents WHERE id = ?", (payload.incident_id,)).fetchone()
    if not inc:
        conn.close()
        raise HTTPException(status_code=404, detail="Incident not found")
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "UPDATE incidents SET status = ?, updated_at = ? WHERE id = ?",
        (payload.status, now, payload.incident_id),
    )
    log_audit(
        conn,
        actor="SOC-Analyst",
        action_type="INCIDENT_UPDATED",
        target=f"Incident #{payload.incident_id}",
        details=payload.note or f"Incident status changed to '{payload.status}'.",
        incident_id=payload.incident_id,
        severity="Info",
    )
    conn.commit()
    conn.close()
    return {"incident_id": payload.incident_id, "status": payload.status}


@router.get("/response/state")
def response_state():
    conn = get_connection()
    incidents = conn.execute("SELECT * FROM incidents ORDER BY id DESC LIMIT 30").fetchall()
    blocked_ips = conn.execute("SELECT * FROM blocked_ips WHERE status = 'active' ORDER BY id DESC").fetchall()
    quarantined_devices = conn.execute("SELECT * FROM devices WHERE status = 'quarantined' ORDER BY id ASC").fetchall()
    restricted_sessions = conn.execute(
        "SELECT * FROM restricted_sessions WHERE status = 'active' ORDER BY id DESC"
    ).fetchall()
    audit_logs = conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 50").fetchall()
    conn.close()

    return {
        "incidents": [row_to_dict(i) for i in incidents],
        "blocked_ips": [dict(b) for b in blocked_ips],
        "quarantined_devices": [dict(d) for d in quarantined_devices],
        "restricted_sessions": [dict(r) for r in restricted_sessions],
        "audit_logs": [dict(a) for a in audit_logs],
    }


@router.get("/audit-logs")
def get_audit_logs(limit: int = Query(default=60, ge=1, le=200)):
    conn = get_connection()
    rows = conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return {"audit_logs": [dict(r) for r in rows]}


class AgentConfigPayload(BaseModel):
    name: str
    role: str
    instructions: str
    permissions: list[str]
    enabled: bool = True


class SettingsPayload(BaseModel):
    profile: dict[str, Any] | None = None
    notifications: dict[str, Any] | None = None
    monitoring: dict[str, Any] | None = None


@router.post("/ml/upload")
async def upload_ml_model(file: UploadFile = File(...)):
    raw_bytes = await file.read()
    if len(raw_bytes) > 50 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="Model file exceeds 50 MB limit.")
    try:
        metrics = validate_and_activate_bundle(raw_bytes, file.filename or "uploaded_model.pkl")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    conn = get_connection()
    log_audit(
        conn,
        actor="SOC-Engineer",
        action_type="MODEL_UPLOADED",
        target=file.filename or "model.pkl",
        details=f"Activated model bundle {metrics.get('model_version')} via Model & Agent Lab.",
        severity="Info",
    )
    conn.commit()
    conn.close()
    return {"status": "activated", "metrics": metrics}


@router.get("/config/agents")
def list_agent_configs():
    conn = get_connection()
    rows = conn.execute("SELECT * FROM agent_configs ORDER BY id ASC").fetchall()
    conn.close()
    return {"agents": [row_to_dict(r) for r in rows]}


@router.put("/config/agents/{agent_id}")
def update_agent_config(agent_id: str, payload: AgentConfigPayload):
    conn = get_connection()
    existing = conn.execute("SELECT id FROM agent_configs WHERE id = ?", (agent_id,)).fetchone()
    if not existing:
        conn.close()
        raise HTTPException(status_code=404, detail=f"Agent '{agent_id}' not found")
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        UPDATE agent_configs
        SET name = ?, role = ?, instructions = ?, permissions_json = ?, enabled = ?, updated_at = ?
        WHERE id = ?
        """,
        (
            payload.name,
            payload.role,
            payload.instructions,
            json.dumps(payload.permissions),
            1 if payload.enabled else 0,
            now,
            agent_id,
        ),
    )
    log_audit(
        conn,
        actor="SOC-Engineer",
        action_type="AGENT_CONFIG_UPDATED",
        target=payload.name,
        details=f"Updated role/instructions/permissions for {agent_id}.",
        severity="Info",
    )
    conn.commit()
    row = conn.execute("SELECT * FROM agent_configs WHERE id = ?", (agent_id,)).fetchone()
    conn.close()
    return {"agent": row_to_dict(row)}


@router.get("/config/settings")
def get_settings():
    conn = get_connection()
    rows = conn.execute("SELECT key, value_json, updated_at FROM app_settings").fetchall()
    conn.close()
    out: dict[str, Any] = {}
    for r in rows:
        out[r["key"]] = json.loads(r["value_json"])
    return {"settings": out}


@router.put("/config/settings")
def update_settings(payload: SettingsPayload):
    conn = get_connection()
    now = datetime.now(timezone.utc).isoformat()
    updates = payload.model_dump(exclude_none=True)
    for key, val in updates.items():
        conn.execute(
            """
            INSERT INTO app_settings (key, value_json, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at
            """,
            (key, json.dumps(val), now),
        )
    log_audit(
        conn,
        actor="SOC-Engineer",
        action_type="SETTINGS_UPDATED",
        target="Platform-Settings",
        details=f"Updated settings sections: {', '.join(updates.keys()) or 'none'}.",
        severity="Info",
    )
    conn.commit()
    rows = conn.execute("SELECT key, value_json FROM app_settings").fetchall()
    conn.close()
    return {"settings": {r["key"]: json.loads(r["value_json"]) for r in rows}}


@router.post("/testing/evaluate")
def evaluate_testing_sample(payload: SimulatePayload):
    """Non-destructive dry-run evaluation for Testing Lab."""
    if payload.scenario not in SCENARIOS:
        raise HTTPException(status_code=400, detail=f"Unknown scenario '{payload.scenario}'.")
    event_data = build_scenario_event(payload.scenario, payload.device_id)
    conn = get_connection()
    dev = conn.execute("SELECT baseline_bytes_out FROM devices WHERE id = ?", (event_data["device_id"],)).fetchone()
    conn.close()
    baseline_bytes = float(dev["baseline_bytes_out"]) if dev else 10.0

    t0 = time.perf_counter()
    ml_result = analyze_event(event_data)
    risk = calculate_risk_score(
        event=event_data,
        ml_result=ml_result,
        baseline_bytes_out=baseline_bytes,
        correlated_alerts_count=1,
    )
    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "scenario": payload.scenario,
        "expected_malicious": payload.scenario != "normal_traffic",
        "event": event_data,
        "ml_result": ml_result,
        "risk": risk,
        "latency_ms": latency_ms,
        "simulated": True,
    }
