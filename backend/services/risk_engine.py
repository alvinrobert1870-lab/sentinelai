"""Module 3: Zero-Trust Risk Assessment Engine.

Combines five transparent indicators into a 0–100 risk score:
1. ML prediction & confidence (0–30 pts)
2. IP reputation / external destination (0–20 pts)
3. Device behavioral anomaly score (0–20 pts)
4. Access behaviour — failed logins, off-hours, unusual ports (0–15 pts)
5. Outbound data transfer volume vs baseline (0–15 pts)
"""

from __future__ import annotations

from typing import Any

# Known high-risk / simulated malicious external IPs for hackathon demo.
BAD_IP_REPUTATION: dict[str, tuple[float, str]] = {
    "185.220.101.47": (20.0, "Known suspicious exit node / exfiltration host"),
    "45.155.205.233": (19.0, "Reported command-and-control (C2) infrastructure"),
    "198.51.100.88": (18.0, "Flagged DDoS botnet amplifier"),
    "203.0.113.19": (17.0, "Anonymous proxy with brute-force reports"),
    "91.214.124.55": (18.0, "Unverified offshore bulletproof hosting IP"),
}

SUSPICIOUS_PORTS = {21, 22, 23, 135, 445, 1433, 3389, 4444, 6667, 8443, 9001}


def classify_severity(risk_score: int) -> str:
    if risk_score >= 71:
        return "High"
    if risk_score >= 31:
        return "Medium"
    return "Low"


def calculate_risk_score(
    event: dict[str, Any],
    ml_result: dict[str, Any],
    baseline_bytes_out: float = 10.0,
    correlated_alerts_count: int = 0,
) -> dict[str, Any]:
    malicious_prob = float(ml_result.get("malicious_probability", 0.0))
    anomaly_score = float(ml_result.get("anomaly_score", 0.0))
    attack_category = str(ml_result.get("attack_category", "BENIGN"))
    dst_ip = str(event.get("dst_ip", ""))
    dst_port = int(event.get("dst_port", 443))
    bytes_out = float(event.get("total_bytes_out", 0.0))
    failed_logins = int(event.get("failed_logins", 0))
    external_ip = int(event.get("external_ip_flag", 0))
    off_hours = int(event.get("off_hours_flag", 0))
    unique_dst_ips = int(event.get("unique_dst_ips", 1))
    connection_freq = float(event.get("connection_freq", 15.0))

    # 1. ML prediction (0–30 pts)
    ml_pts = round(min(30.0, malicious_prob * 30.0), 1)
    ml_reason = (
        f"Random Forest predicted '{attack_category}' ({malicious_prob * 100:.0f}% malicious probability)."
        if attack_category != "BENIGN"
        else f"Random Forest predicted normal traffic ({(1 - malicious_prob) * 100:.0f}% benign confidence)."
    )

    # 2. IP reputation (0–20 pts)
    if dst_ip in BAD_IP_REPUTATION:
        ip_pts, ip_reason = BAD_IP_REPUTATION[dst_ip]
    elif external_ip:
        ip_pts = 11.0 if (bytes_out > 40 or connection_freq > 80 or failed_logins >= 5) else 5.0
        ip_reason = f"External destination {dst_ip} outside corporate trust zone."
    else:
        ip_pts = 8.0 if unique_dst_ips >= 20 else 2.0
        ip_reason = (
            f"Internal subnet sweep across {unique_dst_ips} internal hosts."
            if unique_dst_ips >= 20
            else f"Known internal destination {dst_ip}."
        )

    # 3. Device behavioral anomaly (0–20 pts)
    behavior_pts = round(min(20.0, (anomaly_score / 100.0) * 20.0), 1)
    behavior_reason = f"Isolation Forest anomaly score {anomaly_score:.1f}/100 against normal baseline."

    # 4. Access behaviour (0–15 pts)
    access_pts = 0.0
    access_notes = []
    if failed_logins >= 20:
        access_pts += 11.0
        access_notes.append(f"{failed_logins} failed logins")
    elif failed_logins >= 6:
        access_pts += 7.0
        access_notes.append(f"{failed_logins} failed logins")
    elif failed_logins >= 2:
        access_pts += 3.0
        access_notes.append(f"{failed_logins} failed logins")
    if off_hours:
        access_pts += 3.0
        access_notes.append("off-hours activity")
    if dst_port in SUSPICIOUS_PORTS and (external_ip or failed_logins >= 5 or unique_dst_ips >= 15):
        access_pts += 3.0
        access_notes.append(f"sensitive port {dst_port}")
    access_pts = round(min(15.0, access_pts), 1)
    access_reason = (
        "Indicators: " + ", ".join(access_notes) + "."
        if access_notes
        else "Standard authenticated access pattern during operating hours."
    )

    # 5. Data transfer volume vs baseline (0–15 pts)
    ratio = bytes_out / max(baseline_bytes_out, 1.0)
    if ratio >= 25:
        transfer_pts = 15.0
    elif ratio >= 10:
        transfer_pts = 12.0
    elif ratio >= 4:
        transfer_pts = 8.0
    elif ratio >= 2:
        transfer_pts = 4.0
    else:
        transfer_pts = 1.0
    # Account for high-frequency packet floods even with moderate MB.
    if connection_freq >= 250:
        transfer_pts = max(transfer_pts, 12.0)
    transfer_pts = round(min(15.0, transfer_pts), 1)
    transfer_reason = f"Outbound {bytes_out:.1f} MB ({ratio:.1f}x device baseline of {baseline_bytes_out:.1f} MB)."

    # Small correlation boost for repeated recent suspicious activity on same device/IP.
    corr_bonus = min(6.0, correlated_alerts_count * 2.0) if (ml_pts >= 10 or behavior_pts >= 12) else 0.0
    raw_total = ml_pts + ip_pts + behavior_pts + access_pts + transfer_pts + corr_bonus
    risk_score = int(round(max(0.0, min(100.0, raw_total))))
    severity = classify_severity(risk_score)
    trust_score = max(0, 100 - risk_score)

    if severity == "High":
        recommendation = "Temporarily quarantine device and block suspicious destination IP in the simulated firewall."
    elif severity == "Medium":
        recommendation = "Restrict user session with additional verification checks and inspect evidence report."
    else:
        recommendation = "Continue passive Zero-Trust monitoring."

    factors = [
        {"key": "ml_prediction", "label": "ML Prediction", "score": ml_pts, "max_score": 30, "reason": ml_reason},
        {"key": "ip_reputation", "label": "IP Reputation", "score": ip_pts, "max_score": 20, "reason": ip_reason},
        {"key": "device_behavior", "label": "Behavioral Anomaly", "score": behavior_pts, "max_score": 20, "reason": behavior_reason},
        {"key": "access_behavior", "label": "Access Behaviour", "score": access_pts, "max_score": 15, "reason": access_reason},
        {"key": "data_transfer", "label": "Data Transfer", "score": transfer_pts, "max_score": 15, "reason": transfer_reason},
    ]

    return {
        "risk_score": risk_score,
        "severity": severity,
        "trust_score": trust_score,
        "recommendation": recommendation,
        "correlated_alerts_count": correlated_alerts_count,
        "correlation_bonus": corr_bonus,
        "factors": factors,
    }
