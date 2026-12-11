from datetime import datetime
import json
import os

LOG_PATHS = {
    "Reality_Monitor": "../01-reality-integrity-monitor/logs/integrity_events.log",
    "Honeypot": "../02-hyper-world-honeypot/logs/honeypot_attacks.json",
    "IAM_Access": "../03-hyper-agent-iam/logs/iam_access.log",
    "WAF_Perimeter": "../04-anti-kaiju-waf/logs/waf_blocked_attacks.json",
    "SOAR_Responder": "./logs/soar_containment.json",
}

REPORT_FILE = "./logs/soc_incident_report.json"


def map_mitre_attack(source, incident):
  threat_str = str(
      incident.get("kaiju_threat")
      or incident.get("event")
      or incident.get("status")
      or incident.get("details")
      or ""
  ).lower()

  if source == "Reality_Monitor":
    if "deletion" in threat_str:
      return "Defense Evasion", "T1070 - Indicator Removal"
    return "Impact", "T1565.001 - Stored Data Manipulation"

  if source == "Honeypot":
    return "Credential Access", "T1110 - Brute Force"

  if source == "IAM_Access":
    if "denied" in threat_str or "invalid" in threat_str:
      return "Credential Access", "T1110 - Brute Force"
    return "Defense Evasion", "T1550 - Use Alternate Authentication Material"

  if source == "WAF_Perimeter":
    if "sql" in threat_str:
      return "Initial Access", "T1190 - Exploit Public-Facing Application"
    if "xss" in threat_str or "scripting" in threat_str:
      return "Execution", "T1059.007 - Command and Scripting Interpreter: JavaScript"
    if "traversal" in threat_str:
      return "Discovery", "T1083 - File and Directory Discovery"
    return "Initial Access", "T1190 - Exploit Public-Facing Application"

  if source == "SOAR_Responder":
    return "Mitigation", "M1031 - Network Intrusion Prevention"

  return "Unknown", "T0000 - Unmapped"


def load_logs():
  aggregated_incidents = []

  for source, path in LOG_PATHS.items():
    if not os.path.exists(path):
      print(f"[*] Notice: Log file for {source} not found yet ({path}).")
      continue

    print(f"[*] Ingesting telemetry from {source}...")
    with open(path, "r") as f:
      for line in f:
        line = line.strip()
        if not line:
          continue
        try:
          data = json.loads(line)
        except json.JSONDecodeError:
          data = {
              "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
              "raw_details": line,
              "threat_level": "HIGH",
          }

        data["source_module"] = source
        tactic, technique = map_mitre_attack(source, data)
        data["mitre_tactic"] = tactic
        data["mitre_technique"] = technique
        aggregated_incidents.append(data)

  return aggregated_incidents


def generate_soc_report():
  os.makedirs(os.path.dirname(REPORT_FILE), exist_ok=True)
  incidents = load_logs()

  mitre_counts = {}
  for inc in incidents:
    tech = inc.get("mitre_technique", "Unmapped")
    mitre_counts[tech] = mitre_counts.get(tech, 0) + 1

  report = {
      "command_center": "Junk Defense Systems - Gridman SOC",
      "generation_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
      "total_incidents_processed": len(incidents),
      "mitre_technique_breakdown": mitre_counts,
      "incidents": incidents,
  }

  with open(REPORT_FILE, "w") as f:
    json.dump(report, f, indent=4)

  print(
      f"\n[+] Enriched SOC Report Generated! Total Incidents: {len(incidents)}"
  )
  print("[+] MITRE ATT&CK Breakdown:")
  for tech, count in sorted(
      mitre_counts.items(), key=lambda x: x[1], reverse=True
  ):
    print(f"    - {tech}: {count}")

  print("\n" + "=" * 96)
  print(
      f"{'TIMESTAMP':<19} | {'MODULE':<16} | {'MITRE TECHNIQUE':<34} |"
      f" {'STATUS'}"
  )
  print("=" * 96)
  for inc in incidents[-20:]:  # Show most recent 20 events in terminal
    ts = str(inc.get("timestamp", "N/A"))[:19]
    mod = str(inc.get("source_module", "N/A"))[:16]
    tech = str(inc.get("mitre_technique", "N/A"))[:34]
    status = str(
        inc.get("event")
        or inc.get("action")
        or inc.get("kaiju_threat")
        or inc.get("status")
        or inc.get("threat_level")
        or "ALERT"
    )[:20]
    print(f"{ts:<19} | {mod:<16} | {tech:<34} | {status}")
  print("=" * 96)


if __name__ == "__main__":
  generate_soc_report()

# Append single-line NDJSON stream for Grafana Alloy / Loki ingestion
NDJSON_STREAM = "./logs/mitre_events.jsonl"
with open(NDJSON_STREAM, "w") as jf:
    for inc in load_logs():
        jf.write(json.dumps(inc) + "\n")
print(f"[+] Wrote single-line Loki stream to {NDJSON_STREAM}")
