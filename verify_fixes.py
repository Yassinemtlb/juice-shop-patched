#!/usr/bin/env python3
"""Preuve avant/apres des correctifs Juice Shop.

Usage:
    python verify_fixes.py http://localhost:3000   # instance vulnerable (Docker)
    python verify_fixes.py http://localhost:3001   # instance patchee

Chaque test affiche VULNERABLE ou CORRIGE selon la reponse du serveur.
"""
import base64
import json
import sys
import time
import uuid

import requests

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://localhost:3000").rstrip("/")
T = 10
results = []


def report(name, vulnerable, detail):
    results.append((name, vulnerable, detail))
    print(f"[{'VULNERABLE' if vulnerable else 'CORRIGE   '}] {name} -> {detail}")


def register_and_login():
    email = f"audit_{uuid.uuid4().hex[:8]}@test.local"
    pwd = "Audit!12345"
    requests.post(f"{BASE}/api/Users", timeout=T, json={
        "email": email, "password": pwd, "passwordRepeat": pwd,
        "securityQuestion": {"id": 1, "question": "q", "createdAt": "", "updatedAt": ""},
        "securityAnswer": "a"})
    r = requests.post(f"{BASE}/rest/user/login", json={"email": email, "password": pwd}, timeout=T)
    auth = r.json()["authentication"]
    return auth["token"], auth["bid"]


def jwt_payload(token):
    part = token.split(".")[1]
    part += "=" * (-len(part) % 4)
    return json.loads(base64.urlsafe_b64decode(part))


def main():
    print(f"Cible : {BASE}\n")
    s = requests.get(f"{BASE}/rest/products/search?q=apple", timeout=T)
    print(f"Sanity check /rest/products/search?q=apple -> {s.status_code}\n")

    # 1. SQLi login bypass
    r = requests.post(f"{BASE}/rest/user/login", timeout=T,
                      json={"email": "' or 1=1--", "password": "x"})
    report("SQLi login bypass (CVSS 9.4)", r.status_code == 200 and "token" in r.text,
           f"HTTP {r.status_code}")

    # 2. SQLi UNION sur la recherche
    q = "qwert')) UNION SELECT id,email,password,role,'5','6','7','8','9','10' FROM Users--"
    r = requests.get(f"{BASE}/rest/products/search", params={"q": q}, timeout=T)
    leaked = False
    if r.status_code == 200:
        try:
            leaked = any("@" in str(i.get("name", "")) for i in r.json().get("data", []))
        except ValueError:
            pass
    report("SQLi UNION table Users (CVSS 7.5)", leaked, f"HTTP {r.status_code}, emails exfiltres={leaked}")

    # 3 & 4. IDOR panier (lecture + ecriture) avec deux comptes
    tok_a, bid_a = register_and_login()
    tok_b, bid_b = register_and_login()
    ha = {"Authorization": f"Bearer {tok_a}"}
    hb = {"Authorization": f"Bearer {tok_b}"}

    r = requests.get(f"{BASE}/rest/basket/{bid_a}", headers=hb, timeout=T)
    report("IDOR lecture panier (CVSS 6.5)", r.status_code == 200, f"B lit panier de A -> HTTP {r.status_code}")

    item = requests.post(f"{BASE}/api/BasketItems", headers=ha, timeout=T,
                         json={"ProductId": 1, "BasketId": str(bid_a), "quantity": 1})
    try:
        item_id = item.json()["data"]["id"]
        r = requests.put(f"{BASE}/api/BasketItems/{item_id}", headers=hb, timeout=T, json={"quantity": 5})
        report("IDOR ecriture panier (CVSS 7.1)", r.status_code == 200, f"B modifie item de A -> HTTP {r.status_code}")
    except (KeyError, ValueError):
        print(f"[SKIP] IDOR ecriture : creation item impossible (HTTP {item.status_code})")

    # 5. Route admin sans authentification
    r = requests.get(f"{BASE}/rest/admin/application-configuration", timeout=T)
    report("Route admin non protegee (CVSS 7.5)", r.status_code == 200, f"HTTP {r.status_code}")

    # 6. Hash du mot de passe dans le JWT
    try:
        payload = jwt_payload(tok_a)
        has_hash = bool(payload.get("data", {}).get("password"))
        report("Hash mot de passe dans JWT (CVSS 3.7)", has_hash, f"champ password present={has_hash}")
    except Exception as e:  # noqa: BLE001
        print(f"[SKIP] JWT : {e}")

    # 7. Rate limiting sur le login
    codes = []
    for _ in range(30):
        codes.append(requests.post(f"{BASE}/rest/user/login", timeout=T,
                                   json={"email": "nobody@test.local", "password": "bad"}).status_code)
    report("Absence de rate limiting login", 429 not in codes, f"30 essais -> 429 recu={429 in codes}")

    print("\nResume :", sum(v for _, v, _ in results), "faille(s) encore ouverte(s) sur", len(results))
    sys.exit(1 if any(v for _, v, _ in results) else 0)


if __name__ == "__main__":
    main()
