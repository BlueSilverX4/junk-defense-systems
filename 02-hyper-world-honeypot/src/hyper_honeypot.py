from datetime import datetime
import json
import os
import socket
import sys

# Configuration
HOST = "0.0.0.0"
PORT = 2222  # High port to run without root requirements
LOG_FILE = "./logs/honeypot_attacks.json"


def log_attack(client_ip, client_port, payload):
  os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
  timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

  attack_data = {
      "timestamp": timestamp,
      "source_ip": client_ip,
      "source_port": client_port,
      "payload_captured": payload.strip(),
      "threat_level": "KAIJU_INTRUSION_DETECTED",
  }

  print(
      f"[{timestamp}] [INTRUSION] Attacker: {client_ip}:{client_port} |"
      f" Payload: {payload.strip()}"
  )

  with open(LOG_FILE, "a") as f:
    f.write(json.dumps(attack_data) + "\n")


def start_honeypot():
  server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
  server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

  try:
    server_socket.bind((HOST, PORT))
    server_socket.listen(5)
    print(
        f"[*] Hyper World Honeypot active & listening on {HOST}:{PORT}..."
    )
  except Exception as e:
    print(f"[-] Failed to bind port {PORT}: {e}")
    sys.exit(1)

  while True:
    client_conn, client_addr = server_socket.accept()
    client_ip, client_port = client_addr
    print(f"[*] Connection attempt from {client_ip}:{client_port}")

    try:
      # Send a fake SSH banner to trap automated bots / brute force scripts
      client_conn.sendall(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n")

      # Receive initial probe/credential attempt
      data = client_conn.recv(1024)
      if data:
        payload = data.decode("utf-8", errors="replace")
        log_attack(client_ip, client_port, payload)

        # Simulate access denied / trap termination
        client_conn.sendall(b"Access denied\r\n")
    except Exception as e:
      print(f"[-] Error handling connection: {e}")
    finally:
      client_conn.close()


if __name__ == "__main__":
  start_honeypot()
