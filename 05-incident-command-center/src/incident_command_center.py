from datetime import datetime
import json
import os

# Paths to previous project logs
LOG_PATHS = {
    "Reality_Monitor": "../01-reality-integrity-monitor/logs/integrity_events.log",
    "Honeypot": "../02-hyper-world-honeypot/logs/honeypot_attacks.json",
    "IAM_Access": "../03-hyper-agent-iam/logs/iam_access.log",
    "WAF_Perimeter": "../04-anti-kaiju-waf/logs/waf_blocked_attacks.json",
}

REPORT_FILE = "./logs/soc_incident_report.json"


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
          data["source_module"] = source
          aggregated_incidents.append(data)
        except json.JSONDecodeError:
          # Handle raw text logs (like integrity_events.log if stored differently)
          aggregated_incidents.append({
              "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
              "source_module": source,
              "raw_details": line,
              "threat_level": "HIGH",
          })

  return aggregated_incidents


def generate_soc_report():
  os.makedirs(os.path.dirname(REPORT_FILE), exist_ok=True)
  incidents = load_logs()

  report = {
      "command_center": "Junk Defense Systems - Gridman SOC",
      "generation_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
      "total_incidents_processed": len(incidents),
      "incidents": incidents,
  }

  with open(REPORT_FILE, "w") as f:
    json.dump(report, f, indent=4)

  print(
      f"\n[+] SOC Command Center Report Generated Successfully! Total"
      f" Incidents Aggregated: {len(incidents)}"
  )
  print(f"[+] Saved to: {REPORT_FILE}")

  # Display summary table in terminal
  print("\n" + "=" * 80)
  print(
      f"{'TIMESTAMP':<20} | {'MODULE':<18} | {'STATUS / THREAT LEVEL'}"
  )
  print("=" * 80)
  for inc in incidents:
    ts = inc.get("timestamp", "N/A")
    mod = inc.get("source_module", "N/A")
    status = (
        inc.get("event")
        or inc.get("threat_level")
        or inc.get("status")
        or inc.get("details")
        or "ALERT"
    )
    print(f"{ts:<20} | {mod:<18} | {str(status)[:35]}")
  print("=" * 80)


if __name__ == "__main__":
  generate_soc_report()
