# SentinelAI — API & ML Contracts

## ML Interface (`ml_model/predict.py`)

### Input: `analyze_event(event: dict)`
```json
{
  "flow_duration": 130.0,
  "total_fwd_packets": 3400,
  "total_bwd_packets": 220,
  "total_bytes_out": 1650.0,
  "total_bytes_in": 24.0,
  "dst_port": 443,
  "unique_dst_ips": 3,
  "failed_logins": 2,
  "connection_freq": 140.0,
  "external_ip_flag": 1,
  "off_hours_flag": 1
}
```

### Output
```json
{
  "prediction": "Malicious",
  "attack_category": "DataExfiltration",
  "confidence": 0.99,
  "malicious_probability": 0.99,
  "anomaly_score": 88.4,
  "is_anomaly": true,
  "feature_deviations": [],
  "detected_anomalies": []
}
```

## REST API Endpoints (`http://127.0.0.1:8000/api`)

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health` | DB, ML engine, and investigator mode status |
| GET | `/dashboard/overview` | KPIs, posture, timeline, risk & attack breakdowns |
| GET | `/devices` | All monitored endpoints and Zero-Trust scores |
| GET | `/events` | Filterable network telemetry log |
| POST | `/events/ingest` | Run custom flow through ML → Risk → DB |
| POST | `/simulate` | Trigger named attack or benign scenario |
| GET | `/threats` | ML metrics, suspicious devices, detection history |
| GET | `/ml/metrics` | RF & IF metrics, feature importances, confusion matrix |
| GET | `/incidents` | All incidents with latest investigation metadata |
| GET | `/incidents/{id}` | Full incident, event, device & report detail |
| POST | `/incidents/{id}/investigate` | Generate/regenerate AI investigation report |
| POST | `/response/quarantine` | Simulated quarantine or release device |
| POST | `/response/block-ip` | Simulated firewall block/unblock IP |
| POST | `/response/restrict-session` | Simulated user session restriction |
| POST | `/response/resolve-incident` | Update incident status |
| GET | `/response/state` | Active incidents, blocks, quarantines, audit logs |
| GET | `/audit-logs` | Full security audit trail |
