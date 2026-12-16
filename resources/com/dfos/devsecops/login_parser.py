#!/usr/bin/env python3
# DFOS ZAP login form parser (CSRF-safe).
# Usage: python3 login_parser.py <login.html> <username> <password>
import re, sys, urllib.parse
h = open(sys.argv[1], errors="ignore").read()
data = {}
for tag in re.findall("<input[^>]+>", h, re.I | re.S):
    def attr(a):
        m = re.search(a + '="([^"]*)"', tag, re.I)
        return m.group(1) if m else None
    n = attr("name")
    if not n:
        continue
    t = (attr("type") or "text").lower()
    if t == "hidden":
        data[n] = attr("value") or ""
    elif t == "password" or "pass" in n.lower():
        data[n] = sys.argv[3]
    elif t in ("text", "email"):
        data[n] = sys.argv[2]
if not any("pass" in k.lower() for k in data):
    sys.exit("Password field not detected in login form.")
print(urllib.parse.urlencode(data))
