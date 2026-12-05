#!/usr/bin/env python3
# log_scanner.py
# reads an apache/nginx access log and flags requests that look like attacks.
# learning project. only tested on a made-up log so far.

import re
import sys
from urllib.parse import unquote

# combined log format: ip - - [time] "request" status size "referer" "user agent"
LINE = re.compile(r'^(\S+) .*?"([^"]*)"\s+(\d{3}) .*?"([^"]*)"$')

# attack signatures, checked against the url-decoded request (lowercased)
SIGS = [
    ("path traversal", ["../", "..\\", "/etc/passwd", "/etc/shadow"]),
    ("sql injection probe", ["' or '", "or 1=1", "union select", "'--", "information_schema"]),
    ("sensitive file scanning", ["wp-login", "wp-admin", "/.env", "/.git", "phpmyadmin", "xmlrpc.php"]),
]

# user agents of known scanning tools
SCANNER_UAS = ["sqlmap", "nikto", "nmap", "masscan", "acunetix", "gobuster", "dirbuster"]

def main(path):
    hits = []   # (kind, ip, request, line_no)
    total = 0
    with open(path) as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            total += 1
            m = LINE.match(line)
            if not m:
                continue
            ip, request, status, ua = m.groups()
            url = unquote(request.lower())
            ua_l = ua.lower()
            for kind, needles in SIGS:
                if any(x in url for x in needles):
                    hits.append((kind, ip, request, n))
                    break  # one label per request is enough
            else:
                if any(bot in ua_l for bot in SCANNER_UAS):
                    hits.append(("scanner user-agent", ip, request + f"  (UA: {ua})", n))

    print(f"scanned {total} requests from {path}, {len(hits)} flagged\n")
    for kind, ip, request, n in hits:
        print(f"[{kind}] line {n}")
        print(f"  {ip} -> {request}")

    # count hits per ip so you can see who is noisiest
    counts = {}
    for kind, ip, request, n in hits:
        counts[ip] = counts.get(ip, 0) + 1
    if counts:
        print("\nflagged requests per ip:")
        for ip, c in sorted(counts.items(), key=lambda x: -x[1]):
            print(f"  {ip}: {c}")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: python3 log_scanner.py <access.log file>")
        sys.exit(1)
    main(sys.argv[1])
