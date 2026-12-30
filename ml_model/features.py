"""Canonical feature schema, attack labels, and CIC-IDS2017 column mapping."""

from __future__ import annotations

FEATURE_NAMES: list[str] = [
    "flow_duration",
    "total_fwd_packets",
    "total_bwd_packets",
    "total_bytes_out",
    "total_bytes_in",
    "flow_bytes_per_sec",
    "flow_packets_per_sec",
    "avg_packet_size",
    "dst_port",
    "unique_dst_ips",
    "failed_logins",
    "connection_freq",
    "external_ip_flag",
    "off_hours_flag",
]

FEATURE_LABELS: dict[str, str] = {
    "flow_duration": "Flow Duration (s)",
    "total_fwd_packets": "Outbound Packets",
    "total_bwd_packets": "Inbound Packets",
    "total_bytes_out": "Outbound Data (MB)",
    "total_bytes_in": "Inbound Data (MB)",
    "flow_bytes_per_sec": "Transfer Rate (KB/s)",
    "flow_packets_per_sec": "Packet Rate (pkt/s)",
    "avg_packet_size": "Avg Packet Size (B)",
    "dst_port": "Destination Port",
    "unique_dst_ips": "Unique Dest IPs",
    "failed_logins": "Failed Login Attempts",
    "connection_freq": "Connections / min",
    "external_ip_flag": "External Destination",
    "off_hours_flag": "Off-Hours Activity",
}

ATTACK_CLASSES: list[str] = [
    "BENIGN",
    "DDoS",
    "PortScan",
    "BruteForce",
    "DataExfiltration",
    "Botnet",
]

# Mapping from raw CIC-IDS2017 column headers (stripped) to SentinelAI canonical names.
CIC_IDS2017_COLUMN_MAP: dict[str, str] = {
    "Flow Duration": "flow_duration",
    "Total Fwd Packets": "total_fwd_packets",
    "Total Backward Packets": "total_bwd_packets",
    "Total Length of Fwd Packets": "total_bytes_out",
    "Total Length of Bwd Packets": "total_bytes_in",
    "Flow Bytes/s": "flow_bytes_per_sec",
    "Flow Packets/s": "flow_packets_per_sec",
    "Average Packet Size": "avg_packet_size",
    "Destination Port": "dst_port",
}


def map_cic_label(raw_label: str) -> str:
    """Normalize raw CIC-IDS2017 label strings into SentinelAI canonical classes."""
    label = str(raw_label).strip().upper()
    if label == "BENIGN":
        return "BENIGN"
    if "DDOS" in label or "DOS" in label or "HEARTBLEED" in label:
        return "DDoS"
    if "PORTSCAN" in label or "PORT SCAN" in label:
        return "PortScan"
    if "PATATOR" in label or "BRUTE" in label or "SSH" in label or "FTP" in label:
        return "BruteForce"
    if "INFILTRATION" in label or "EXFIL" in label or "WEB ATTACK" in label:
        return "DataExfiltration"
    if "BOT" in label:
        return "Botnet"
    return "Botnet"
