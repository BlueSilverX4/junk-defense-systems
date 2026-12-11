import hashlib
import json
import os
import time
from datetime import datetime

# Configuration
MONITORED_DIR = "./target_realm"
BASELINE_FILE = "./configs/baseline.json"
LOG_FILE = "./logs/integrity_events.log"


def calculate_sha256(file_path):
  sha256_hash = hashlib.sha256()
  try:
    with open(file_path, "rb") as f:
      for byte_block in iter(lambda: f.read(4096), b""):
        sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()
  except Exception as e:
    return None


def generate_baseline():
  os.makedirs(os.path.dirname(BASELINE_FILE), exist_ok=True)
  baseline = {}
  if not os.path.exists(MONITORED_DIR):
    os.makedirs(MONITORED_DIR)

  for root, dirs, files in os.walk(MONITORED_DIR):
    for file in files:
      path = os.path.join(root, file)
      file_hash = calculate_sha256(path)
      if file_hash:
        baseline[path] = file_hash

  with open(BASELINE_FILE, "w") as f:
    json.dump(baseline, f, indent=4)
  print(
      f"[*] Baseline established for {len(baseline)} files in"
      f" '{MONITORED_DIR}'."
  )


def log_event(event_type, filepath, details):
  os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
  timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
  log_entry = {
      "timestamp": timestamp,
      "event": event_type,
      "target": filepath,
      "details": details,
  }
  print(f"[{timestamp}] [{event_type.upper()}] {filepath} - {details}")
  with open(LOG_FILE, "a") as f:
    f.write(json.dumps(log_entry) + "\n")


def monitor_integrity():
  if not os.path.exists(BASELINE_FILE):
    print("[-] No baseline found. Run generation first.")
    return

  with open(BASELINE_FILE, "r") as f:
    baseline = json.load(f)

  print("[*] Reality Integrity Monitor active. Scanning for alterations...")

  while True:
    current_files = {}
    for root, dirs, files in os.walk(MONITORED_DIR):
      for file in files:
        path = os.path.join(root, file)
        file_hash = calculate_sha256(path)
        if file_hash:
          current_files[path] = file_hash

    # Check for modifications or deletions
    for path, old_hash in baseline.items():
      if path not in current_files:
        log_event(
            "DELETION",
            path,
            "File removed from reality (Missing from baseline).",
        )
      elif current_files[path] != old_hash:
        log_event(
            "MODIFICATION",
            path,
            "Reality alteration detected! Hash mismatch.",
        )

    # Check for new unauthorized files
    for path in current_files:
      if path not in baseline:
        log_event(
            "CREATION", path, "Anomaly introduced (Unauthorized new file)."
        )

    time.sleep(5)


if __name__ == "__main__":
  import sys

  if len(sys.argv) > 1 and sys.argv[1] == "baseline":
    generate_baseline()
  else:
    monitor_integrity()
