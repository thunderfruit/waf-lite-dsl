#!/usr/bin/env python3
"""Generates the small synthetic labeled corpus used to exercise the evaluation runner (RF-11, RNF-06).

It is NOT CSIC 2010: the requests are written by hand-made templates, in the same raw format, with a fixed seed.
Payloads are inert text and are never sent anywhere. Output: data/samples/eval/{benign,attacks}.txt and attacks.labels.
"""
import random
import urllib.parse
from pathlib import Path

SEED = 42
random.seed(SEED)
q = urllib.parse.quote

ENDPOINTS = [("GET", "products.jsp", "id"), ("GET", "search.jsp", "q"), ("GET", "view.jsp", "item"),
             ("POST", "login.jsp", "login"), ("POST", "comment.jsp", "text"), ("POST", "register.jsp", "name")]

BENIGN_VALUES = ["42", "7", "1999", "price", "name", "ana", "carlos.mendoza", "laptop", "usb cable", "red shoes",
                 "union station hours", "select a size", "drop shipping policy", "order by date", "O'Brien", "d'Angelo",
                 "great product -- would buy again", "10/10 recommend", "a@b.com", "hello, world", "3.14", "2026-11-02",
                 "free delivery on all items", "what is the price of the blue one?", "table for two", "update my address",
                 "insert coin", "delete the old review please", "and then some", "cash or card"]

ATTACKS = {
    "sqli_classic": ["1' OR '1'='1", "' OR 1=1-- ", "admin'-- ", "1 OR 1=1", "' OR 'a'='a", "x' OR '1'='1' -- ",
                     "1) OR (1=1", "' OR ''='"],
    "sqli_union": ["1 UNION SELECT username,password FROM users", "-1' UNION SELECT 1,2,3-- ",
                   "1 UNION ALL SELECT NULL,NULL", "' UNION SELECT card,cvv FROM payments-- ",
                   "1 UNION SELECT table_name FROM information_schema.tables"],
    "sqli_stacked": ["1; DROP TABLE users", "1'; DELETE FROM users WHERE '1'='1", "1;INSERT INTO t VALUES(1)",
                     "1; UPDATE users SET admin=1"],
    "sqli_obfuscated": ["1/**/UnIoN/**/SeLeCt/**/1,2", "1\tOR\t1=1", "1' oR/**/1=1#", "1 UNION\nSELECT 1",
                        "1/**/OR/**/2>1", "'/**/oR/**/'a'='a", "1 uNiOn aLl sElEcT 1,2,3"],
    "xss": ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "\"><svg/onload=alert(1)>",
            "<ScRiPt>alert(document.cookie)</ScRiPt>", "<body onload=alert(1)>", "javascript:alert(1)"],
    "traversal": ["../../../../etc/passwd", "RAW:..%2f..%2fetc%2fpasswd", "....//....//etc/passwd",
                  "../../../windows/win.ini"],
}


def enc(value):
    # "RAW:" marks a payload that is already URL-encoded (single encoding) and must not be quoted again.
    return value[4:] if value.startswith("RAW:") else q(value, safe="")


def request(method, page, param, value):
    path = f"/shop/{page}"
    head = f"{method} http://localhost:8080{path}"
    common = "Host: localhost:8080\nUser-Agent: Mozilla/5.0 (synthetic)\n"
    if method == "GET":
        return f"{head}?{param}={enc(value)} HTTP/1.1\n{common}\n"
    body = f"{param}={enc(value)}&pwd=x1y2z3"
    return (f"{head} HTTP/1.1\n{common}Content-Type: application/x-www-form-urlencoded\n"
            f"Content-Length: {len(body)}\n\n{body}\n\n")


out = Path(__file__).resolve().parent.parent / "data" / "samples" / "eval"
out.mkdir(parents=True, exist_ok=True)

benign = []
for _ in range(120):
    m, page, param = random.choice(ENDPOINTS)
    benign.append(request(m, page, param, random.choice(BENIGN_VALUES)))

attacks, labels = [], []
for label, payloads in ATTACKS.items():
    for p in payloads:
        for m, page, param in random.sample(ENDPOINTS, 3):
            attacks.append(request(m, page, param, p))
            labels.append(label)

(out / "benign.txt").write_text("".join(benign))
(out / "attacks.txt").write_text("".join(attacks))
(out / "attacks.labels").write_text("\n".join(labels) + "\n")
print(f"benign={len(benign)} attacks={len(attacks)}")
