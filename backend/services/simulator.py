"""Interactive network traffic and attack scenario simulator for SentinelAI."""

from __future__ import annotations

import random
from typing import Any

INTERNAL_DESTS = ["10.0.1.10", "10.0.1.20", "10.0.0.5", "10.0.1.30", "10.0.1.50"]
BENIGN_EXTERNAL_DESTS = ["142.250.190.46", "52.94.236.248", "13.107.42.14", "104.16.132.229"]

SCENARIOS: dict[str, dict[str, Any]] = {
    "data_exfiltration": {
        "label": "Data Exfiltration",
        "description": "Employee-PC-04 uploads ~1.8 GB to an unfamiliar external IP off-hours.",
        "severity_hint": "High",
    },
    "ddos_spike": {
        "label": "DDoS Traffic Spike",
        "description": "API-Gateway-01 hit by a sudden high-rate packet and request flood.",
        "severity_hint": "High",
    },
    "port_scan": {
        "label": "Internal Port Scan",
        "description": "Employee-PC-07 rapidly probes 58 internal hosts across sensitive ports.",
        "severity_hint": "Medium",
    },
    "brute_force": {
        "label": "Brute-Force Login Attack",
        "description": "HR-Laptop-03 generates 48 failed SSH/RDP login attempts against Finance-Srv-01.",
        "severity_hint": "High",
    },
    "botnet_beacon": {
        "label": "Botnet C2 Beacon",
        "description": "Employee-PC-02 makes off-hours encrypted callbacks to a known C2 server.",
        "severity_hint": "High",
    },
    "normal_traffic": {
        "label": "Normal Corporate Traffic",
        "description": "Baseline employee activity within normal volume and connection frequency.",
        "severity_hint": "Low",
    },
}


def build_scenario_event(scenario: str, device_id: str | None = None) -> dict[str, Any]:
    scenario = scenario.lower().strip()

    if scenario == "data_exfiltration":
        dev = device_id or "Employee-PC-04"
        bytes_out = round(random.uniform(1450.0, 2350.0), 1)
        bytes_in = round(random.uniform(12.0, 34.0), 1)
        duration = round(random.uniform(95.0, 210.0), 1)
        return {
            "device_id": dev,
            "src_ip": "10.0.2.14",
            "dst_ip": "185.220.101.47",
            "dst_port": random.choice([443, 8443, 9001]),
            "protocol": "TCP",
            "flow_duration": duration,
            "total_fwd_packets": random.randint(2900, 4900),
            "total_bwd_packets": random.randint(180, 420),
            "total_bytes_out": bytes_out,
            "total_bytes_in": bytes_in,
            "unique_dst_ips": random.randint(2, 5),
            "failed_logins": random.randint(1, 3),
            "connection_freq": round(random.uniform(108.0, 168.0), 1),
            "external_ip_flag": 1,
            "off_hours_flag": 1,
            "scenario_tag": "data_exfiltration",
        }

    if scenario == "ddos_spike":
        dev = device_id or "API-Gateway-01"
        bytes_out = round(random.uniform(210.0, 460.0), 1)
        bytes_in = round(random.uniform(45.0, 110.0), 1)
        duration = round(random.uniform(0.8, 3.5), 2)
        return {
            "device_id": dev,
            "src_ip": "10.0.0.5",
            "dst_ip": "198.51.100.88",
            "dst_port": random.choice([80, 443]),
            "protocol": random.choice(["TCP", "UDP"]),
            "flow_duration": duration,
            "total_fwd_packets": random.randint(4600, 8200),
            "total_bwd_packets": random.randint(40, 180),
            "total_bytes_out": bytes_out,
            "total_bytes_in": bytes_in,
            "unique_dst_ips": random.randint(1, 4),
            "failed_logins": 0,
            "connection_freq": round(random.uniform(480.0, 760.0), 1),
            "external_ip_flag": 1,
            "off_hours_flag": random.choice([0, 1]),
            "scenario_tag": "ddos_spike",
        }

    if scenario == "port_scan":
        dev = device_id or "Employee-PC-07"
        return {
            "device_id": dev,
            "src_ip": "10.0.2.17",
            "dst_ip": random.choice(INTERNAL_DESTS),
            "dst_port": random.choice([22, 135, 445, 3306, 3389, 5432]),
            "protocol": "TCP",
            "flow_duration": round(random.uniform(0.4, 2.2), 2),
            "total_fwd_packets": random.randint(520, 980),
            "total_bwd_packets": random.randint(110, 260),
            "total_bytes_out": round(random.uniform(1.4, 4.8), 2),
            "total_bytes_in": round(random.uniform(0.7, 2.5), 2),
            "unique_dst_ips": random.randint(44, 78),
            "failed_logins": random.randint(0, 2),
            "connection_freq": round(random.uniform(220.0, 340.0), 1),
            "external_ip_flag": 0,
            "off_hours_flag": random.choice([0, 1]),
            "scenario_tag": "port_scan",
        }

    if scenario == "brute_force":
        dev = device_id or "HR-Laptop-03"
        return {
            "device_id": dev,
            "src_ip": "10.0.3.23",
            "dst_ip": "203.0.113.19",
            "dst_port": random.choice([22, 3389]),
            "protocol": "TCP",
            "flow_duration": round(random.uniform(18.0, 48.0), 1),
            "total_fwd_packets": random.randint(360, 620),
            "total_bwd_packets": random.randint(320, 580),
            "total_bytes_out": round(random.uniform(5.2, 14.5), 2),
            "total_bytes_in": round(random.uniform(4.1, 11.8), 2),
            "unique_dst_ips": random.randint(1, 3),
            "failed_logins": random.randint(32, 64),
            "connection_freq": round(random.uniform(128.0, 195.0), 1),
            "external_ip_flag": 1,
            "off_hours_flag": 1,
            "scenario_tag": "brute_force",
        }

    if scenario == "botnet_beacon":
        dev = device_id or "Employee-PC-02"
        return {
            "device_id": dev,
            "src_ip": "10.0.2.12",
            "dst_ip": "45.155.205.233",
            "dst_port": random.choice([6667, 4444, 9001]),
            "protocol": "TCP",
            "flow_duration": round(random.uniform(45.0, 120.0), 1),
            "total_fwd_packets": random.randint(580, 960),
            "total_bwd_packets": random.randint(460, 820),
            "total_bytes_out": round(random.uniform(32.0, 74.0), 1),
            "total_bytes_in": round(random.uniform(22.0, 58.0), 1),
            "unique_dst_ips": random.randint(8, 16),
            "failed_logins": random.randint(2, 6),
            "connection_freq": round(random.uniform(150.0, 225.0), 1),
            "external_ip_flag": 1,
            "off_hours_flag": 1,
            "scenario_tag": "botnet_beacon",
        }

    # Default: normal benign corporate traffic
    pool = [
        ("Employee-PC-01", "10.0.2.11"),
        ("Employee-PC-05", "10.0.2.15"),
        ("Finance-Srv-01", "10.0.1.10"),
        ("DB-Prod-02", "10.0.1.20"),
        ("Exec-Laptop-09", "10.0.4.19"),
        ("Employee-PC-04", "10.0.2.14"),
    ]
    picked_dev, picked_ip = random.choice(pool)
    if device_id:
        picked_dev = device_id
    is_ext = 1 if random.random() < 0.25 else 0
    return {
        "device_id": picked_dev,
        "src_ip": picked_ip,
        "dst_ip": random.choice(BENIGN_EXTERNAL_DESTS if is_ext else INTERNAL_DESTS),
        "dst_port": random.choice([443, 80, 53, 5432, 8080]),
        "protocol": random.choice(["TCP", "HTTPS", "DNS"]),
        "flow_duration": round(random.uniform(2.5, 18.0), 2),
        "total_fwd_packets": random.randint(45, 220),
        "total_bwd_packets": random.randint(60, 260),
        "total_bytes_out": round(random.uniform(2.1, 18.5), 2),
        "total_bytes_in": round(random.uniform(4.0, 32.0), 2),
        "unique_dst_ips": random.randint(2, 7),
        "failed_logins": random.choice([0, 0, 0, 0, 1]),
        "connection_freq": round(random.uniform(8.0, 28.0), 1),
        "external_ip_flag": is_ext,
        "off_hours_flag": 0,
        "scenario_tag": "normal_traffic",
    }
