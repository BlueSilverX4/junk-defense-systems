import urllib.parse
import urllib.request

TARGET_URL = "http://127.0.0.1:5000/"

PAYLOADS = [
    ("Normal Traffic", "?user=gridman"),
    ("SQL Injection Kaiju", "?user=admin' OR 1=1 --"),
    ("XSS Kaiju", "?search=<script>alert('kaiju')</script>"),
    ("Directory Traversal Kaiju", "?file=../../etc/passwd"),
]


def test_waf():
  print("[*] Launching simulated attacks against Anti-Kaiju WAF...")
  for name, query in PAYLOADS:
    url = TARGET_URL + query
    print(f"\n[Testing] {name} -> {url}")
    try:
      req = urllib.request.Request(url)
      with urllib.request.urlopen(req) as response:
        print(f"[Allowed] Status Code: {response.status}")
    except urllib.error.HTTPError as e:
      print(
          f"[Blocked] WAF successfully intercepted! Status Code: {e.code} |"
          f" Response: {e.read().decode()}"
      )
    except Exception as e:
      print(f"[Error] Connection failed: {e}")


if __name__ == "__main__":
  test_waf()
