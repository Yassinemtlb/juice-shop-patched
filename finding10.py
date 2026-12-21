from pathlib import Path
from collections import Counter
import re

logs = Path("logs_docker")
results = []

for file in sorted(logs.rglob("access.log*")):
    if not file.is_file() or file.suffix == ".gz":
        continue

    for line in file.read_text(errors="ignore").splitlines():
        match = re.search(
            r'POST /rest/user/login HTTP/[\d.]+"\s+(\d{3})',
            line
        )
        if match:
            results.append(int(match.group(1)))

counts = Counter(results)

print("=" * 55)
print(" FINDING 10 - LOGIN RATE LIMITING")
print(" Target   : http://localhost:3000")
print(" Endpoint : POST /rest/user/login")
print(" Method   : HTTP Access Log Analysis")
print("=" * 55)

print(f"[+] Total requests : {len(results)}")

for code, count in sorted(counts.items()):
    print(f"[+] HTTP {code} : {count}")

print("-" * 55)

if not results:
    print("[?] INCONCLUSIVE - No matching logs found")
elif counts[429]:
    print("[+] HTTP 429 observed - Rate limiting indicated")
else:
    print("[!] HTTP 429 not observed in available logs")
    print("[?] Further validation required")

print("=" * 55)