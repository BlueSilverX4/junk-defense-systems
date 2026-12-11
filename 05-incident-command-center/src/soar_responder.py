from collections import Counter
from datetime import datetime
import json
import os
import subprocess

# Configuration
HONEYPOT_LOG = "../02-hyper-world-honeypot/logs/honeypot_attacks.json"
WAF_LOG = "../04-anti-kaiju-waf/logs/waf_blocked_attacks.json"
SOAR_LOG = "./logs/soar_containment.json"

# Safety Settings
DRY_RUN = True  # Set to False ONLY when testing with non-localhost external/VM IPs
SAFELIST_IPS = {"127.0.0.1", "::1", "localhost"}
BLOCK_THRESHOLD = 2  # Number of malicious hits before triggering containment


def log_soar_action(target_ip, hit_count, action_taken, rule_cmd):
  os.makedirs(os.path.dirname(SOAR_LOG), exist_ok=True)
  timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
  entry = {
      "timestamp": timestamp,
      "playbook": "GRIDMAN_PERIMETER_ISOLATION",
      "target_ip": target_ip,
      "offense_count": hit_count,
      "action": action_taken,
      "command": rule_cmd,
  }
  print(
      f"[{timestamp}] [SOAR-RESPOND] IP: {target_ip} (Hits: {hit_count}) ->"
      f" {action_taken}"
  )
  with open(SOAR_LOG, "a") as f:
    f.write(json.dumps(entry) + "\n")


def gather_attacker_ips():
  ip_counter = Counter()
  for log_path in [HONEYPOT_LOG, WAF_LOG]:
    if not os.path.exists(log_path):
      continue
    with open(log_path, "r") as f:
      for line in f:
        line = line.strip()
        if not line:
          continue
        try:
          data = json.loads(line)
          src_ip = data.get("source_ip")
          if src_ip:
            ip_counter[src_ip] += 1
        except json.JSONDecodeError:
          continue
  return ip_counter


def execute_containment(ip):
  cmd = ["sudo", "iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"]
  cmd_str = " ".join(cmd)

  if ip in SAFELIST_IPS:
    log_soar_action(
        ip,
        ip_hits[ip],
        "SIMULATED_DROP (Safelisted Localhost Protected)",
        cmd_str,
    )
    return

  if DRY_RUN:
    log_soar_action(
        ip, ip_hits[ip], "DRY_RUN_BLOCK (Firewall Rule Staged)", cmd_str
    )
  else:
    try:
      subprocess.run(cmd, check=True)
      log_soar_action(
          ip, ip_hits[ip], "ACTIVE_BLOCK_ENFORCED (iptables DROP)", cmd_str
      )
    except subprocess.CalledProcessError as e:
      log_soar_action(ip, ip_hits[ip], f"BLOCK_FAILED: {e}", cmd_str)


if __name__ == "__main__":
  print("[*] Initializing Gridman SOAR Active Response Engine...")
  ip_hits = gather_attacker_ips()

  if not ip_hits:
    print(
        "[*] No threat actor IPs found in Honeypot or WAF logs yet. Perimeter"
        " quiet."
    )
  else:
    for ip, count in ip_hits.items():
      if count >= BLOCK_THRESHOLD:
        execute_containment(ip)
      else:
        print(
            f"[*] Monitoring {ip}: {count}/{BLOCK_THRESHOLD} hits (Below"
            " containment threshold)."
        )
