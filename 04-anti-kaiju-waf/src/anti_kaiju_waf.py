from datetime import datetime
import json
import os
import re
from flask import Flask, jsonify, request

app = Flask(__name__)

# Configuration
LOG_FILE = "./logs/waf_blocked_attacks.json"

# Malicious Signature Patterns (Kaiju Attack Vectors)
SIGNATURES = {
    "SQL_Injection": re.compile(
        r"(union\s+select|or\s+1=1|--|;',)", re.IGNORECASE
    ),
    "Cross_Site_Scripting": re.compile(
        r"(<script>|javascript:|onerror=|onload=)", re.IGNORECASE
    ),
    "Directory_Traversal": re.compile(r"(\.\./|\.\.\\|/etc/passwd)", re.IGNORECASE),
}


def log_blocked_attack(client_ip, endpoint, attack_type, payload):
  os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
  timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
  log_entry = {
      "timestamp": timestamp,
      "source_ip": client_ip,
      "endpoint": endpoint,
      "kaiju_threat": attack_type,
      "payload": payload,
      "status": "BLOCKED_AND_DEFEATED",
  }
  print(
      f"[{timestamp}] [WAF-BLOCK] Kaiju Attack Detected ({attack_type}) from"
      f" {client_ip} on {endpoint}"
  )
  with open(LOG_FILE, "a") as f:
    f.write(json.dumps(log_entry) + "\n")


@app.route("/", methods=["GET", "POST"])
def secure_gateway():
  client_ip = request.remote_addr
  # Inspect query parameters and form data / body
  inspection_target = str(request.args.to_dict()) + str(request.form.to_dict())
  if request.is_json:
    inspection_target += str(request.get_json(silent=True))

  # Scan for signatures
  for attack_type, pattern in SIGNATURES.items():
    if pattern.search(inspection_target):
      log_blocked_attack(client_ip, request.path, attack_type, inspection_target)
      return (
          jsonify({
              "error": (
                  "Kaiju Attack Blocked by Anti-Kaiju WAF! Perimeter secure."
              ),
              "threat_type": attack_type,
          }),
          403,
      )

  return (
      jsonify({
          "status": "Access Granted",
          "message": (
              "Hyper World perimeter clear. Welcome, Hyper Agent."
          ),
      }),
      200,
  )


if __name__ == "__main__":
  print("[*] Anti-Kaiju WAF Gateway active on http://127.0.0.1:5000")
  app.run(host="127.0.0.1", port=5000, debug=False)
