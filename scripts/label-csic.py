#!/usr/bin/env python3
"""Labels each CSIC 2010 attack request by the content of its payload, one label per line, in file order.

Usage: label-csic.py anomalousTrafficTest.txt > data/datasets/csic2010/attacks.labels
The criterion looks only at the decoded request text (up to three decoding passes), never at what WAF-Lite or any
baseline detects, so the in-scope subset is not chosen by detectability. Order of checks matters: a payload with
SQL syntax is sqli even if it also sits in an unknown parameter. Labels: sqli, xss, traversal (../ only), ssi_cmd (SSI and OS commands), crlf, other.
CSIC 2010 has no official attack types; these labels are a heuristic. The text is read as inert data.
"""
import re
import sys
from urllib.parse import unquote_plus

SPLIT = re.compile(r"\n(?=(?:GET|POST|PUT) http)")
SQLI = re.compile(
    r"('|\")\s*(or|and)\b|\b(or|and)\s+['\"(]?\w+['\"]?\s*(=|like|>|<)|union\s+(all\s+)?select|select\s.+\sfrom|"
    r";\s*(drop|insert|update|delete|shutdown)\b|--\s|--$|/\*|\b(sleep|benchmark|waitfor)\b|information_schema|"
    r"\b(or|and)\s+\d+\s*=\s*\d+|'\s*;|\bdrop\s+table\b|\bxp_cmdshell\b", re.I)
XSS = re.compile(r"<\s*script|<\s*img|<\s*iframe|<\s*svg|onerror\s*=|onload\s*=|onmouseover\s*=|javascript:|alert\s*\(", re.I)
TRAVERSAL = re.compile(r"\.\./|\.\.\\|boot\.ini|win\.ini|/proc/self", re.I)
SSI_CMD = re.compile(r"<!--\s*#\s*(exec|include)|/etc/passwd|\brm\s+-rf", re.I)
CRLF = re.compile(r"\r\n|\r|\n")


def decode(s):
    for _ in range(3):
        nxt = unquote_plus(s, errors="replace")
        if nxt == s:
            break
        s = nxt
    return s


def label(request):
    head, _, body = request.partition("\n\n")
    target = head.split("\n", 1)[0].split(" ")[1]
    text = decode(target + "&" + body.strip())
    for name, pattern in (("sqli", SQLI), ("xss", XSS), ("traversal", TRAVERSAL), ("ssi_cmd", SSI_CMD), ("crlf", CRLF)):
        if pattern.search(text):
            return name
    return "other"


if __name__ == "__main__":
    reqs = [r for r in SPLIT.split(open(sys.argv[1], encoding="latin-1").read()) if r.strip()]
    print("\n".join(label(r) for r in reqs))
