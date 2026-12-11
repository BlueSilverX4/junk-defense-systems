from datetime import datetime, timedelta
import json
import os
import jwt

# Configuration
SECRET_KEY = "junk_shop_secret_hyper_key"  # In production, use environment variables
LOG_FILE = "./logs/iam_access.log"

# Mock User Database with Roles
USERS = {
    "gridman": {"password": "AccesserPassword1!", "role": "HyperAgent"},
    "alexis": {"password": "RogueEntity99!", "role": "Unauthorized"},
}


def log_auth_event(username, role, status, details):
  os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
  timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
  log_entry = {
      "timestamp": timestamp,
      "username": username,
      "role": role,
      "status": status,
      "details": details,
  }
  print(f"[{timestamp}] [IAM-{status.upper()}] User: {username} | {details}")
  with open(LOG_FILE, "a") as f:
    f.write(json.dumps(log_entry) + "\n")


def authenticate_agent(username, password):
  if username not in USERS:
    log_auth_event(username, "Unknown", "Denied", "User not found")
    return None

  user = USERS[username]
  if user["password"] != password:
    log_auth_event(
        username, user["role"], "Denied", "Invalid credentials / password mismatch"
    )
    return None

  # Check if user has HyperAgent role
  if user["role"] != "HyperAgent":
    log_auth_event(
        username,
        user["role"],
        "Denied",
        "Insufficient privileges (Not a Hyper Agent)",
    )
    return None

  # Generate secure JWT token expiring in 15 minutes
  payload = {
      "sub": username,
      "role": user["role"],
      "exp": datetime.utcnow() + timedelta(minutes=15),
  }
  token = jwt.encode(payload, SECRET_KEY, algorithm="HS256")
  log_auth_event(username, user["role"], "Success", "JWT Access Token issued")
  return token


def verify_hyper_token(token):
  try:
    payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
    return True, payload
  except jwt.ExpiredSignatureError:
    return False, "Token expired (Access revoked)"
  except jwt.InvalidTokenError:
    return False, "Invalid token signature (Tampered session)"


if __name__ == "__main__":
  print("[*] Initializing Hyper Agent IAM Authentication Test...")

  # Test 1: Valid Hyper Agent Login
  print("\n--- Test 1: Authorized Hyper Agent (Gridman) ---")
  token = authenticate_agent("gridman", "AccesserPassword1!")
  if token:
    print(f"[+] Issued Token: {token}")
    valid, details = verify_hyper_token(token)
    print(f"[*] Token Verification: {valid} | Details: {details}")

  # Test 2: Unauthorized Rogue Attempt (Alexis)
  print("\n--- Test 2: Unauthorized Entity (Alexis) ---")
  bad_token = authenticate_agent("alexis", "RogueEntity99!")

  # Test 3: Tampered Token Check
  print("\n--- Test 3: Tampered Token Injection ---")
  if token:
    tampered_token = token + "fakechars"
    valid, details = verify_hyper_token(tampered_token)
    print(f"[*] Tampered Token Verification: {valid} | Details: {details}")
