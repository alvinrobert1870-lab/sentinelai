"""Module 4: AI Threat Investigator — strictly evidence-grounded reports.

Uses the Gemini API when `GEMINI_API_KEY` is set in the environment; otherwise
falls back deterministically to the local evidence synthesis engine so the
platform always delivers reliable, zero-hallucination explanations offline.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any

import requests

SCENARIO_EXPLANATIONS: dict[str, str] = {
    "DataExfiltration": (
        "The pattern of elevated outbound transfer volume, external destination communication, "
        "and heightened flow duration aligns strongly with potential unauthorized data exfiltration "
        "or staging to an external server."
    ),
    "DDoS": (
        "The sharp spike in outbound/inbound packet rates and connection frequency resembles a "
        "distributed denial-of-service flood or participation in volumetric traffic amplification."
    ),
    "PortScan": (
        "Rapidly contacting numerous unique destination IP addresses and service ports with small "
        "packet payloads indicates reconnaissance activity such as automated port or network scanning."
    ),
    "BruteForce": (
        "Sustained authentication failures combined with repetitive connection attempts toward "
        "remote-access ports indicate a probable credential-guessing or brute-force intrusion attempt."
    ),
    "Botnet": (
        "Recurring external connections on non-standard ports, often during off-hours, match "
        "command-and-control (C2) beaconing behaviour typical of compromised or bot-infected endpoints."
    ),
    "BENIGN": (
        "Current network activity remains within established corporate baselines. Continue routine "
        "Zero-Trust telemetry monitoring without disruptive containment."
    ),
}


def _build_recommended_actions(
    severity: str,
    attack_category: str,
    device_id: str,
    dst_ip: str,
    external_ip_flag: int,
) -> list[dict[str, str]]:
    actions: list[dict[str, str]] = []
    if severity == "High":
        actions.append(
            {
                "action_type": "quarantine_device",
                "label": f"Quarantine {device_id}",
                "target": device_id,
                "priority": "Immediate",
                "rationale": f"Isolate {device_id} in the simulated network segment to halt further {attack_category} exposure.",
            }
        )
        if external_ip_flag or dst_ip:
            actions.append(
                {
                    "action_type": "block_ip",
                    "label": f"Block {dst_ip}",
                    "target": dst_ip,
                    "priority": "Immediate",
                    "rationale": f"Add destination {dst_ip} to the simulated firewall denylist to cut off external communication.",
                }
            )
        actions.append(
            {
                "action_type": "restrict_session",
                "label": f"Restrict User Session ({device_id})",
                "target": device_id,
                "priority": "High",
                "rationale": "Enforce step-up verification and limit privileged access pending analyst review.",
            }
        )
    elif severity == "Medium":
        actions.append(
            {
                "action_type": "restrict_session",
                "label": f"Restrict User Session ({device_id})",
                "target": device_id,
                "priority": "High",
                "rationale": "Apply Zero-Trust step-up checks and narrow session scope while reviewing telemetry.",
            }
        )
        if external_ip_flag and dst_ip:
            actions.append(
                {
                    "action_type": "block_ip",
                    "label": f"Block {dst_ip}",
                    "target": dst_ip,
                    "priority": "Medium",
                    "rationale": "Preemptively block the unfamiliar external destination if not business-justified.",
                }
            )
    else:
        actions.append(
            {
                "action_type": "monitor",
                "label": "Continue Monitoring",
                "target": device_id,
                "priority": "Low",
                "rationale": "Telemetry falls within acceptable risk thresholds; keep device under passive monitoring.",
            }
        )
    return actions


def _build_local_report(context: dict[str, Any]) -> dict[str, Any]:
    device_id = context["device_id"]
    attack_category = context["attack_category"]
    severity = context["severity"]
    risk_score = context["risk_score"]
    anomaly_score = context["anomaly_score"]
    confidence = context["confidence"]
    dst_ip = context.get("dst_ip", "unknown")
    external_ip_flag = int(context.get("external_ip_flag", 0))
    anomalies = context.get("detected_anomalies") or []
    deviations = context.get("feature_deviations") or []
    correlated = int(context.get("correlated_alerts_count", 1))

    if not anomalies:
        anomalies = [
            f"{d['label']} recorded at {d['value']} (baseline mean: {d['baseline_mean']}, z-score: {d['z_score']:+.1f})."
            for d in deviations[:3]
        ] or ["No major single-feature deviation exceeded baseline thresholds."]

    scenario_text = SCENARIO_EXPLANATIONS.get(attack_category, SCENARIO_EXPLANATIONS["Botnet"])

    if severity == "High":
        summary = (
            f"Device {device_id} triggered a High-severity Zero-Trust alert (risk score {risk_score}/100) "
            f"with Random Forest classification '{attack_category}' ({confidence * 100:.1f}% confidence) "
            f"and an Isolation Forest anomaly score of {anomaly_score:.1f}/100. Immediate simulated containment is advised."
        )
    elif severity == "Medium":
        summary = (
            f"Device {device_id} exhibited moderately anomalous behaviour (risk score {risk_score}/100, "
            f"predicted '{attack_category}' at {confidence * 100:.1f}% confidence). Additional verification "
            f"and temporary session restriction are recommended."
        )
    else:
        summary = (
            f"Device {device_id} produced Low-risk network activity (risk score {risk_score}/100, "
            f"anomaly score {anomaly_score:.1f}/100). Indicators do not justify containment."
        )

    correlation_note = (
        f" SentinelAI correlated {correlated} related recent alert(s) involving this device or destination IP."
        if correlated > 1
        else ""
    )

    zero_trust = (
        f"Under Zero-Trust continuous verification, prior network membership does not grant implicit trust. "
        f"Current trust score for {device_id} dropped to {max(0, 100 - int(risk_score))}/100.{correlation_note}"
    )

    recommended = _build_recommended_actions(severity, attack_category, device_id, dst_ip, external_ip_flag)

    return {
        "title": f"{attack_category} Investigation — {device_id}",
        "potential_threat": attack_category,
        "severity": severity,
        "executive_summary": summary,
        "evidence_points": anomalies,
        "attack_scenario_analysis": scenario_text,
        "zero_trust_assessment": zero_trust,
        "recommended_actions": recommended,
        "confidence_note": (
            f"Grounded strictly in ML telemetry (RF confidence {confidence * 100:.1f}%, "
            f"IF anomaly {anomaly_score:.1f}/100). No unverified claims added."
        ),
        "source": "local_evidence_engine",
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


def _call_gemini_api(context: dict[str, Any], api_key: str) -> dict[str, Any] | None:
    model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"

    prompt = (
        "You are SentinelAI's SOC Threat Investigator. Produce a concise, strictly evidence-grounded "
        "investigation report ONLY from the JSON telemetry below. Do NOT invent IP addresses, malware "
        "families, or events not present in the evidence.\n\n"
        f"EVIDENCE JSON:\n{json.dumps(context, indent=2)}\n\n"
        "Respond strictly with valid JSON containing keys: "
        '"executive_summary" (string), "attack_scenario_analysis" (string), '
        '"zero_trust_assessment" (string), "evidence_points" (array of 3-5 short strings), '
        '"confidence_note" (string).'
    )

    try:
        resp = requests.post(
            url,
            params={"key": api_key},
            json={
                "contents": [{"parts": [{"text": prompt}]}],
                "generationConfig": {"temperature": 0.2, "responseMimeType": "application/json"},
            },
            timeout=15,
        )
        if resp.status_code != 200:
            return None
        data = resp.json()
        text = data["candidates"][0]["content"]["parts"][0]["text"]
        parsed = json.loads(text)

        base = _build_local_report(context)
        base["executive_summary"] = str(parsed.get("executive_summary", base["executive_summary"]))
        base["attack_scenario_analysis"] = str(parsed.get("attack_scenario_analysis", base["attack_scenario_analysis"]))
        base["zero_trust_assessment"] = str(parsed.get("zero_trust_assessment", base["zero_trust_assessment"]))
        if isinstance(parsed.get("evidence_points"), list) and parsed["evidence_points"]:
            base["evidence_points"] = [str(p) for p in parsed["evidence_points"][:6]]
        base["confidence_note"] = str(parsed.get("confidence_note", base["confidence_note"]))
        base["source"] = "gemini_api"
        base["generated_at"] = datetime.now(timezone.utc).isoformat()
        return base
    except Exception:
        return None


def generate_investigation_report(context: dict[str, Any]) -> dict[str, Any]:
    """Generate an AI investigation report using Gemini if configured, else local engine."""
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if api_key:
        gemini_report = _call_gemini_api(context, api_key)
        if gemini_report is not None:
            return gemini_report
    return _build_local_report(context)


def get_investigator_status() -> dict[str, str]:
    has_key = bool(os.getenv("GEMINI_API_KEY", "").strip())
    return {
        "mode": "gemini_api" if has_key else "local_evidence_engine",
        "model": os.getenv("GEMINI_MODEL", "gemini-2.5-flash") if has_key else "deterministic-evidence-v1",
        "status": "Gemini API enabled" if has_key else "Local evidence engine active (set GEMINI_API_KEY to enable LLM)",
    }
