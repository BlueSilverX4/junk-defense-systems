# Junk Defense Systems

A modular Blue Team Security Operations Center (SOC) suite built on Kali Linux, inspired by *SSSS.GRIDMAN*. It combines host integrity monitoring, honeypot deception, JWT/RBAC identity enforcement, inline web attack filtering, automated SOAR containment, MITRE ATT&CK enrichment, lightweight Docker orchestration, and Grafana Alloy/Loki telemetry streaming.

---

## Architecture Overview

| Module | Directory | Role & Capabilities | Primary Output |
| :--- | :--- | :--- | :--- |
| **Reality Integrity Monitor** | `01-reality-integrity-monitor/` | Baseline SHA-256 file integrity monitoring (FIM) over `target_realm/` (`config.txt`, `rogue_kaiju.sh`) to catch file creation, modification, and deletion. | `logs/integrity_events.log` |
| **Hyper World Honeypot** | `02-hyper-world-honeypot/` | TCP socket decoy (`hyper_honeypot.py`) with attack simulation (`simulate_attack.py`) to capture unauthorized connection and brute-force attempts. | `logs/honeypot_attacks.json` |
| **Hyper Agent IAM** | `03-hyper-agent-iam/` | Role-Based Access Control (RBAC) and JWT token issuance/verification (`hyper_iam.py`) to log allowed, denied, and tampered access attempts. | `logs/iam_access.log` |
| **Anti-Kaiju WAF** | `04-anti-kaiju-waf/` | Inline web filter (`anti_kaiju_waf.py`) detecting and blocking SQL injection, cross-site scripting (XSS), and directory traversal attempts. | `logs/waf_blocked_attacks.json` |
| **Incident Command Center** | `05-incident-command-center/` | Aggregates multi-module telemetry, enriches events with MITRE ATT&CK tactics/techniques, runs automated SOAR containment (`soar_responder.py`), and generates reports. | `logs/soc_incident_report.json`, `logs/mitre_events.jsonl`, `logs/soar_containment.json` |

---

## v2 Capabilities

* **Automated SOAR Response (`soar_responder.py`)**: Evaluates attacker source IPs across Honeypot and WAF logs against a configurable block threshold, protects safelisted loopback addresses (`127.0.0.1`, `::1`, `localhost`), and stages or enforces `iptables` `DROP` rules (`DRY_RUN` supported for safe testing).
* **MITRE ATT&CK Enrichment (`incident_command_center.py`)**: Maps ingested security events to standardized MITRE ATT&CK tactics and techniques (such as `T1565.001`, `T1110`, `T1059.007`, `T1083`, `T1190`, `T1550`, and `M1031`) and writes a single-line NDJSON stream (`mitre_events.jsonl`) alongside `soc_incident_report.json`.
* **Lightweight Docker & Compose (`Dockerfile`, `docker-compose.yml`, `requirements.txt`)**: Containerizes `anti-kaiju-waf`, `hyper-agent-iam`, and `incident-command-center` on a slim Python base with memory and CPU limits while mounting host `logs/` directories for persistent telemetry.
* **Grafana Alloy & Loki Observability**: Streams module logs and `mitre_events.jsonl` via Grafana Alloy into Loki for querying in Grafana Explore and building SOC dashboards.

---

## Repository Structure

```text
junk-defense-systems/
├── 01-reality-integrity-monitor/
│   ├── configs/baseline.json
│   ├── logs/integrity_events.log
│   ├── screenshots/
│   ├── src/integrity_monitor.py
│   └── target_realm/
├── 02-hyper-world-honeypot/
│   ├── logs/honeypot_attacks.json
│   ├── screenshots/
│   └── src/{hyper_honeypot.py,simulate_attack.py}
├── 03-hyper-agent-iam/
│   ├── logs/iam_access.log
│   ├── screenshots/
│   └── src/hyper_iam.py
├── 04-anti-kaiju-waf/
│   ├── logs/waf_blocked_attacks.json
│   └── src/anti_kaiju_waf.py
├── 05-incident-command-center/
│   ├── logs/{soc_incident_report.json,mitre_events.jsonl,soar_containment.json}
│   └── src/{incident_command_center.py,soar_responder.py}
├── observability/
├── screenshots/
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
└── README.md
Running the Suite
1. Run SOAR Containment & MITRE Aggregation Locally
Bash
cd ~/junk-defense-systems/05-incident-command-center
python3 src/soar_responder.py
python3 src/incident_command_center.py
2. Run with Docker Compose
Bash
cd ~/junk-defense-systems
docker compose up --build -d
docker compose ps
docker compose logs incident-command-center
docker compose down
3. Stream to Loki with Grafana Alloy
Configure Grafana Alloy to scrape the module log files and 05-incident-command-center/logs/mitre_events.jsonl with job="junk-defense-systems", then query in Grafana Explore using LogQL:

Code snippet
sum by (mitre_technique) (count_over_time({job="junk-defense-systems", filename=~".*mitre_events.jsonl"} | json | mitre_technique != "" [$__range]))
Verification & Screenshots
Module and lab verification captures are stored under each module's screenshots/ directory (01_folder_structure.png, 02_integrity_monitor.png, 03_hyper_honeypot.png, 04_hypter_agent_iam_token.png) and the root screenshots/ directory.
