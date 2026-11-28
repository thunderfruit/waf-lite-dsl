#!/usr/bin/env python3
"""Baseline (b): ModSecurity (libmodsecurity) with the OWASP Core Rule Set over the same CSIC 2010 requests.

Usage: baseline_modsecurity.py <modsecurity_check binary> <paranoia 1-4>[:<rule id to remove>,...] <benign.txt> <attacks.txt> [out.csv [attacks.labels]]
The optional rule ids after ':' are removed with SecRuleRemoveById (a standard CRS exclusion; the name gets a
'_minus<ids>' suffix so tuned runs are never mixed up with the default ones).
A request is positive when CRS blocks it (inbound anomaly score at or above the CRS default threshold, 5).
CRS must be installed (Fedora: mod_security_crs, libmodsecurity); see CRS_DIR below. Requests are read as
inert text and fed to the library in memory: no server runs and nothing is sent anywhere.
"""
import os
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(__file__))
from baseline_libinjection import load, metrics  # noqa: E402

CRS_DIR = "/usr/share/mod_modsecurity_crs/rules"
CRS_SETUP = "/etc/httpd/modsecurity.d/crs-setup.conf"


def config(paranoia, removed=()):
    drop = "".join(f"SecRuleRemoveById {i}\n" for i in removed)
    return f"""SecRuleEngine On
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:Content-Type "^application/x-www-form-urlencoded" "id:200001,phase:1,pass,nolog,ctl:requestBodyProcessor=URLENCODED"
Include {CRS_SETUP}
SecAction "id:900000,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level={paranoia}"
Include {CRS_DIR}/*.conf
{drop}"""


def encode(request):
    head, _, body = request.partition("\n\n")
    lines = head.split("\n")
    method, target, _ = lines[0].split(" ", 2)
    parts = urlsplit(target)
    uri = parts.path + ("?" + parts.query if parts.query else "")
    fields = [method, uri, "\n".join(lines[1:]), body.strip()]
    return " ".join(f.encode("latin-1", "replace").hex() for f in fields)


def flags(binary, conf, requests):
    payload = "\n".join(encode(r) for r in requests) + "\n"
    out = subprocess.run([binary, conf], input=payload, capture_output=True, text=True, check=True).stdout.split()
    assert len(out) == len(requests), (len(out), len(requests))
    return [x == "1" for x in out]


def main():
    binary, level, benign, attacks = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
    paranoia, _, ids = level.partition(":")
    removed = [i for i in ids.split(",") if i]
    with tempfile.NamedTemporaryFile("w", suffix=".conf") as conf:
        conf.write(config(int(paranoia), removed))
        conf.flush()
        b, a = load(benign), load(attacks)
        fp = sum(flags(binary, conf.name, b))
        hits = flags(binary, conf.name, a)
    name = f"b_modsecurity_crs_pl{paranoia}" + (f"_minus{'_'.join(removed)}" if removed else "")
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
