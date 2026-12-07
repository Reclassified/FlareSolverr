#!/usr/bin/env python3
"""
cf_bench.py — escalating Cloudflare pass/fail bench for a FlareSolverr-compatible server.

Zero dependencies (standard library only). Works on Windows/macOS/Linux with Python 3.

Usage:
    python cf_bench.py                         # tests http://localhost:8191/v1
    python cf_bench.py http://localhost:8191/v1
    python cf_bench.py http://localhost:8191/v1  https://your-indexer.example/  https://another.example/
    # (any URLs after the endpoint are tested too, labelled "custom")

Env:
    FLARESOLVERR_URL   override the endpoint (same as first arg)
    MAX_TIMEOUT_MS     FlareSolverr internal solve budget per request (default 60000)
    CAPTCHA            if set to "1", also prints a hint when a FAIL looks captcha-gated

Read the result column:
    PASS  solved        -> hit a real challenge ("Just a moment...") and cleared it   <- the meaningful win
    PASS  not detected  -> no challenge was shown (easy target / already-clear page)
    FAIL  <message>      -> timed out or errored on that tier (note which URL)
    ERROR <message>      -> couldn't reach the server / bad response
"""

import json
import os
import sys
import time
import urllib.request
import urllib.error

ENDPOINT = (sys.argv[1] if len(sys.argv) > 1 else
            os.environ.get("FLARESOLVERR_URL", "http://localhost:8191/v1"))
MAX_TIMEOUT_MS = int(os.environ.get("MAX_TIMEOUT_MS", "60000"))
CUSTOM_URLS = sys.argv[2:]

# (tier, label, url) — ordered easy -> hard.
TARGETS = [
    ("1 soft",      "Soft Turnstile demo",        "https://nowsecure.nl"),
    ("2 js-chal",   "Real CF 'Just a moment'",    "https://www.scrapingcourse.com/cloudflare-challenge"),
    ("3 turnstile", "Interactive Turnstile demo", "https://2captcha.com/demo/cloudflare-turnstile"),
    # --- ADD YOUR OWN CLOUDFLARE-PROTECTED INDEXER URLS BELOW (this is the real test) ---
    # ("4 indexer", "My indexer", "https://your-indexer.example/"),
]
TARGETS += [("custom", "custom", u) for u in CUSTOM_URLS]


def probe(url):
    payload = json.dumps({
        "cmd": "request.get",
        "url": url,
        "maxTimeout": MAX_TIMEOUT_MS,
    }).encode("utf-8")
    req = urllib.request.Request(
        ENDPOINT, data=payload,
        headers={"Content-Type": "application/json"},
    )
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=(MAX_TIMEOUT_MS / 1000) + 30) as r:
            body = json.load(r)
    except urllib.error.HTTPError as e:            # FlareSolverr returns errors as 500 w/ JSON body
        try:
            body = json.load(e)
        except Exception:
            return ("ERROR", f"HTTP {e.code}", time.time() - t0)
    except Exception as e:                          # connection refused, DNS, read timeout, etc.
        return ("ERROR", type(e).__name__ + ": " + str(e)[:60], time.time() - t0)

    dt = time.time() - t0
    status = body.get("status")
    msg = (body.get("message") or "").strip()
    http = (body.get("solution") or {}).get("status")
    low = msg.lower()

    if status == "ok":
        if "solved" in low:
            detail = f"solved (HTTP {http})"
        elif "not detected" in low:
            detail = f"not detected (HTTP {http})"
        else:
            detail = f"{msg[:28]} (HTTP {http})"
        return ("PASS", detail, dt)
    return ("FAIL", msg[:60] or "unknown", dt)


def main():
    print()
    print(f"  endpoint : {ENDPOINT}")
    print(f"  budget   : {MAX_TIMEOUT_MS/1000:.0f}s/request")
    print()
    print(f"  {'result':6} {'tier':12} {'target':30} {'time':>7}  detail")
    print(f"  {'-'*6} {'-'*12} {'-'*30} {'-'*7}  {'-'*34}")

    rows = []
    for tier, label, url in TARGETS:
        res, detail, dt = probe(url)
        rows.append((res, tier, label, url, detail, dt))
        name = (label if label != "custom" else url)[:30]
        print(f"  {res:6} {tier:12} {name:30} {dt:6.1f}s  {detail}")
        if os.environ.get("CAPTCHA") == "1" and res == "FAIL" and "captcha" in detail.lower():
            print(f"         ^ looks captcha-gated — try CAPTCHA_SOLVER=capsolver + CAPTCHA_API_KEY and re-run")

    passes = sum(1 for r in rows if r[0] == "PASS")
    solved = sum(1 for r in rows if r[0] == "PASS" and "solved" in r[4])
    print()
    print(f"  {passes}/{len(rows)} passed   ({solved} actually solved a live challenge)")
    print()


if __name__ == "__main__":
    main()
