import socket
import time

TARGET_HOST = "127.0.0.1"
TARGET_PORT = 2222


def launch_kaiju_attack():
  print("[*] Simulating Kaiju threat probe against Hyper World Honeypot...")
  try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect((TARGET_HOST, TARGET_PORT))

    # Read banner
    banner = s.recv(1024)
    print(f"[+] Banner received: {banner.decode().strip()}")

    # Send fake credentials / exploit payload
    payload = "root:GridmanKaijuPassword123!\n"
    s.sendall(payload.encode())

    response = s.recv(1024)
    print(f"[+] Server response: {response.decode().strip()}")
    s.close()
  except Exception as e:
    print(f"[-] Simulation failed: {e}")


if __name__ == "__main__":
  launch_kaiju_attack()
