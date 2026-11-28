#!/usr/bin/env python3
"""Converts the IEEE DataPort workbook "Apache Web Server - Access Log Pre-processing for Web Intrusion Detection"
(sheet "Main") to an Apache combined-format log that waf-lite reads with --log.

Usage: python3 -I scripts/xlsx_to_access_log.py <workbook.xlsx> <out.log>      (needs openpyxl, in a virtualenv)
The workbook's `detected` column is NOT an attack label: it is a country formula (AMAN/DICURIGAI) or a per-IP
BAHAYA tag, and only 1 of 37,693 requests contains an injection pattern. Use the log as real traffic of another
application (false positives, parse rate), never as ground truth for SQLi or XSS.
About 6,700 rows have the user agent in the size column (shifted spreadsheet columns): they are repaired here.
"""
import sys

import openpyxl


def quote(value):
    return str(value if value not in (None, "") else "-").replace("\\", "\\\\").replace('"', '\\"')


def main(src, dst):
    sheet = openpyxl.load_workbook(src, read_only=True)["Main"]
    written = repaired = 0
    with open(dst, "w", encoding="utf-8") as out:
        for ip, when, gmt, request, status, size, referer, agent, *_ in sheet.iter_rows(min_row=2, values_only=True):
            if not (ip and when and request):
                continue
            if isinstance(size, str) and not size.strip().lstrip("-").isdigit():
                agent, size, repaired = size, None, repaired + 1
            stamp = when.strftime("%d/%b/%Y:%H:%M:%S") + " " + str(gmt or "+0000").strip("]")
            out.write(f'{ip} - - [{stamp}] "{quote(request)}" {status if status is not None else "-"} '
                      f'{size if size is not None else "-"} "{quote(referer)}" "{quote(agent)}"\n')
            written += 1
    print(f"{written} lines written, {repaired} shifted rows repaired")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
