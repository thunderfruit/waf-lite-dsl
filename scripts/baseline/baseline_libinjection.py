#!/usr/bin/env python3
"""Baseline (b): libinjection (SQLi + XSS) over the same CSIC 2010 requests that WAF-Lite evaluates.

Usage: baseline_libinjection.py <libinjection_check binary> <passes> <benign.txt> <attacks.txt> [out.csv [attacks.labels]]
With a labels file (one type per attack, see scripts/label-csic.py) the CSV also has one row per attack type.
A request is positive when libinjection flags the decoded request path or any decoded parameter value
(GET query and form-urlencoded body). <passes> is how many times each value is percent-decoded (1 = what
a typical WAF does, 3 = the same as WAF-Lite). Inputs are inert text and are never executed.
"""
import re
import subprocess
import sys
from urllib.parse import unquote_plus

REQ_START = re.compile(r"\n(?=(?:GET|POST|PUT) http)")


def decode(s, passes):
    for _ in range(passes):
        nxt = unquote_plus(s, errors="replace")
        if nxt == s:
            break
        s = nxt
    return s


def inputs(request, passes):
    head, _, body = request.partition("\n\n")
    target = head.split("\n", 1)[0].split(" ")[1]
    path, _, query = target.partition("?")
    values = [decode(path, passes)]
    for part in (query, body.strip()):
        for pair in filter(None, part.split("&")):
            values.append(decode(pair.partition("=")[2], passes))
    return values


def flags(binary, requests, passes):
    per_request = [inputs(r, passes) for r in requests]
    payload = "\n".join(v.encode("utf-8", "replace").hex() for vs in per_request for v in vs) + "\n"
    out = subprocess.run([binary], input=payload, capture_output=True, text=True, check=True).stdout.split()
    results, i = [], 0
    for vs in per_request:
        results.append(any(x == "1" for x in out[i:i + len(vs)]))
        i += len(vs)
    return results


def load(path):
    return [r for r in REQ_START.split(open(path, encoding="latin-1").read()) if r.strip()]


def metrics(tp, fp, n_a, n_b):
    tpr, fpr = tp / n_a, fp / n_b
    prec = tp / (tp + fp) if tp + fp else 0.0
    f1 = 2 * prec * tpr / (prec + tpr) if prec + tpr else 0.0
    return f"{tp},{fp},{n_b - fp},{n_a - tp},{tpr:.4f},{fpr:.4f},{prec:.4f},{f1:.4f}"


def main():
    binary, passes, benign, attacks = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
    b, a = load(benign), load(attacks)
    fp = sum(flags(binary, b, passes))
    hits = flags(binary, a, passes)
    name = f"b_libinjection_{passes}pass"
    rows = [f"{name},all,{metrics(sum(hits), fp, len(a), len(b))}"]
    if len(sys.argv) > 6:
        labels = open(sys.argv[6]).read().split()
        for kind in sorted(set(labels)):
            idx = [i for i, l in enumerate(labels) if l == kind]
            rows.append(f"{name},{kind},{metrics(sum(hits[i] for i in idx), fp, len(idx), len(b))}")
    print("\n".join(rows))
    if len(sys.argv) > 5:
        with open(sys.argv[5], "w") as f:
            f.write("method,attack_type,tp,fp,tn,fn,tpr,fpr,precision,f1\n" + "\n".join(rows) + "\n")


if __name__ == "__main__":
    main()
