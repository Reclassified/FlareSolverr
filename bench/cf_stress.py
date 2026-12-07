#!/usr/bin/env python3
"""
cf_stress.py — load / stress harness for a FlareSolverr-compatible server.

Zero dependencies (standard library only). Python 3.8+. Windows/macOS/Linux.

It answers "what can this thing actually take?":
  - how many concurrent solves before success rate drops or latency explodes
  - latency distribution (p50/p95/p99/max) under load
  - throughput (solves/min)
  - how it behaves over a sustained run (leaks, zombie Chromes, degradation)
  - the classified failure breakdown (from the detection state machine) under pressure
  - optional: peak RAM / CPU / live Chrome process count sampled from `docker stats`

MODES
  burst  (default)  fire --requests total at --concurrency in parallel, once
  ramp              step concurrency through --ramp, --per-step requests each
  soak              hold --concurrency for --duration seconds, continuously

EXAMPLES
  python cf_stress.py                                   # burst: 20 req @ 5 concurrent, solve target
  python cf_stress.py --mode ramp --ramp 1,2,5,10,20    # find the concurrency ceiling
  python cf_stress.py --mode soak --concurrency 4 --duration 600   # 10-min stability soak
  python cf_stress.py http://192.168.10.159:8191/v1 --docker-stats fs-sm
  python cf_stress.py --target all --requests 30 --csv run.csv

IMPORTANT — be a good citizen
  Point heavy concurrent load at CF *demo* endpoints (the defaults) and your own
  indexers at a modest rate. Blasting real third-party sites will get your IP
  Cloudflare-banned within minutes (every result turns into [ip_banned]) and is
  abusive. The ban path is worth *one small* test, not your whole run.

CACHE NOTE
  FlareSolverr caches cookies per-domain (default TTL 1800s). Repeated hits to the
  SAME domain are cache hits (~0s), NOT browser launches — that measures cache
  throughput, not the solver. To actually stress the browser:
    * a cold burst to one domain launches `concurrency` Chromes on the first wave, or
    * use --target all / several --url distinct domains, or
    * restart the container (cold cache) between runs.
"""

import argparse
import csv as csvmod
import json
import os
import re
import statistics
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

# (key, label, url) — CF challenge demo endpoints, safe to hit.
TIERS = {
    "soft":      ("soft",      "Soft challenge",          "https://nowsecure.nl"),
    "solve":     ("js-chal",   "Real CF 'Just a moment'", "https://www.scrapingcourse.com/cloudflare-challenge"),
    "turnstile": ("turnstile", "Interactive Turnstile",   "https://2captcha.com/demo/cloudflare-turnstile"),
}

_REASON_RE = re.compile(r"\[(\w+)\]")


# --------------------------------------------------------------------------- probe
def probe(endpoint, target, timeout_ms):
    """Fire one request. Returns a dict describing the outcome."""
    tier, label, url = target
    payload = json.dumps({"cmd": "request.get", "url": url,
                          "maxTimeout": timeout_ms}).encode("utf-8")
    req = urllib.request.Request(endpoint, data=payload,
                                 headers={"Content-Type": "application/json"})
    t0 = time.time()
    body = None
    try:
        with urllib.request.urlopen(req, timeout=(timeout_ms / 1000) + 30) as r:
            body = json.load(r)
    except urllib.error.HTTPError as e:          # FlareSolverr errors come back as 500 + JSON
        try:
            body = json.load(e)
        except Exception:
            return _row(tier, url, "error", f"HTTP {e.code}", time.time() - t0, None)
    except Exception as e:                        # refused / DNS / read timeout
        return _row(tier, url, "error", type(e).__name__, time.time() - t0, None)

    dt = time.time() - t0
    status = body.get("status")
    msg = (body.get("message") or "").strip()
    http = (body.get("solution") or {}).get("status")
    low = msg.lower()

    if status == "ok":
        if "solved" in low:
            return _row(tier, url, "solved", f"HTTP {http}", dt, None)
        if "not detected" in low:
            return _row(tier, url, "no_challenge", f"HTTP {http}", dt, None)
        return _row(tier, url, "ok_other", msg[:40], dt, None)

    m = _REASON_RE.search(msg)
    reason = m.group(1) if m else "timeout" if "timeout" in low else "error"
    return _row(tier, url, "failed", msg[:60], dt, reason)


def _row(tier, url, outcome, detail, dt, reason):
    return {"tier": tier, "url": url, "outcome": outcome,
            "detail": detail, "secs": dt, "reason": reason}


# --------------------------------------------------------------------------- runners
def run_burst(endpoint, targets, n, concurrency, timeout_ms):
    """Fire n requests across a pool of `concurrency` workers; return (results, wall)."""
    results = []
    t0 = time.time()
    with ThreadPoolExecutor(max_workers=concurrency) as ex:
        futs = [ex.submit(probe, endpoint, targets[i % len(targets)], timeout_ms)
                for i in range(n)]
        for f in as_completed(futs):
            results.append(f.result())
    return results, time.time() - t0


def run_soak(endpoint, targets, concurrency, duration, timeout_ms):
    """Hold `concurrency` workers busy for `duration` seconds; return (results, wall)."""
    deadline = time.time() + duration
    results, lock, idx = [], threading.Lock(), [0]

    def worker():
        while time.time() < deadline:
            with lock:
                t = targets[idx[0] % len(targets)]
                idx[0] += 1
            r = probe(endpoint, t, timeout_ms)
            with lock:
                results.append(r)

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(concurrency)]
    t0 = time.time()
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    return results, time.time() - t0


# --------------------------------------------------------------------------- docker sampler
class DockerSampler(threading.Thread):
    """Best-effort: poll `docker stats` + chrome process count for a container."""
    def __init__(self, container, interval=2.0):
        super().__init__(daemon=True)
        self.container, self.interval = container, interval
        self._stop = threading.Event()
        self.max_mem_mb = 0.0
        self.max_cpu = 0.0
        self.max_chrome = 0
        self.ok = False

    def run(self):
        while not self._stop.is_set():
            try:
                out = subprocess.run(
                    ["docker", "stats", "--no-stream", "--format",
                     "{{.MemUsage}}|{{.CPUPerc}}", self.container],
                    capture_output=True, text=True, timeout=10)
                if out.returncode == 0 and "|" in out.stdout:
                    self.ok = True
                    mem_s, cpu_s = out.stdout.strip().split("|", 1)
                    self.max_mem_mb = max(self.max_mem_mb, _mem_mb(mem_s))
                    self.max_cpu = max(self.max_cpu, _pct(cpu_s))
                n = self._chrome_count()
                if n is not None:
                    self.max_chrome = max(self.max_chrome, n)
            except Exception:
                pass
            self._stop.wait(self.interval)

    def _chrome_count(self):
        for cmd in (["docker", "exec", self.container, "pgrep", "-c", "chrome"],
                    ["docker", "exec", self.container, "sh", "-c",
                     "ls -1 /proc/*/comm 2>/dev/null | wc -l"]):
            try:
                out = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
                if out.returncode == 0 and out.stdout.strip().isdigit():
                    return int(out.stdout.strip())
            except Exception:
                continue
        return None

    def stop(self):
        self._stop.set()


def _mem_mb(s):
    # "123.4MiB / 7.5GiB" -> MB of the used side
    used = s.split("/")[0].strip().upper()
    num = float(re.sub(r"[^0-9.]", "", used) or 0)
    if "GIB" in used or "GB" in used:
        return num * 1024
    if "KIB" in used or "KB" in used:
        return num / 1024
    return num  # MiB/MB


def _pct(s):
    return float(re.sub(r"[^0-9.]", "", s) or 0)


# --------------------------------------------------------------------------- stats helpers
def pctl(vals, p):
    if not vals:
        return 0.0
    s = sorted(vals)
    k = max(0, min(len(s) - 1, int(round((p / 100) * (len(s) - 1)))))
    return s[k]


def summarize(results, wall):
    n = len(results)
    lat = [r["secs"] for r in results]
    by_outcome, by_reason = {}, {}
    for r in results:
        by_outcome[r["outcome"]] = by_outcome.get(r["outcome"], 0) + 1
        if r["reason"]:
            by_reason[r["reason"]] = by_reason.get(r["reason"], 0) + 1
    ok = by_outcome.get("solved", 0) + by_outcome.get("no_challenge", 0) + by_outcome.get("ok_other", 0)
    return {
        "n": n, "wall": wall,
        "ok": ok, "success_rate": (100 * ok / n) if n else 0.0,
        "rpm": (60 * n / wall) if wall else 0.0,
        "p50": pctl(lat, 50), "p95": pctl(lat, 95), "p99": pctl(lat, 99),
        "max": max(lat) if lat else 0.0, "mean": statistics.mean(lat) if lat else 0.0,
        "by_outcome": by_outcome, "by_reason": by_reason,
    }


def fetch_stats_json(endpoint):
    base = endpoint.rsplit("/v1", 1)[0].rstrip("/")
    try:
        with urllib.request.urlopen(base + "/stats?format=json", timeout=10) as r:
            return json.load(r)
    except Exception:
        return None


# --------------------------------------------------------------------------- printing
def print_summary(title, s):
    print(f"\n  == {title} ==")
    print(f"  requests    {s['n']}   ok {s['ok']}  ({s['success_rate']:.0f}% success)")
    print(f"  throughput  {s['rpm']:.1f} req/min   wall {s['wall']:.1f}s")
    print(f"  latency     p50 {s['p50']:.1f}s  p95 {s['p95']:.1f}s  "
          f"p99 {s['p99']:.1f}s  max {s['max']:.1f}s")
    oc = "  ".join(f"{k}:{v}" for k, v in sorted(s["by_outcome"].items()))
    print(f"  outcomes    {oc or '-'}")
    if s["by_reason"]:
        rc = "  ".join(f"{k}:{v}" for k, v in sorted(s["by_reason"].items(),
                                                     key=lambda kv: -kv[1]))
        print(f"  failures    {rc}")


def print_ramp_header():
    print(f"\n  {'conc':>4}  {'req':>4}  {'ok%':>5}  {'rpm':>6}  "
          f"{'p50':>6}  {'p95':>6}  {'p99':>6}  {'max':>6}  failures")
    print(f"  {'-'*4}  {'-'*4}  {'-'*5}  {'-'*6}  {'-'*6}  {'-'*6}  {'-'*6}  {'-'*6}  {'-'*20}")


def print_ramp_row(conc, s):
    rc = ",".join(f"{k}:{v}" for k, v in sorted(s["by_reason"].items(),
                                                key=lambda kv: -kv[1])) or "-"
    print(f"  {conc:>4}  {s['n']:>4}  {s['success_rate']:>4.0f}%  {s['rpm']:>6.1f}  "
          f"{s['p50']:>5.1f}s  {s['p95']:>5.1f}s  {s['p99']:>5.1f}s  {s['max']:>5.1f}s  {rc}")


def dump_csv(path, results):
    with open(path, "w", newline="") as f:
        w = csvmod.writer(f)
        w.writerow(["tier", "url", "outcome", "reason", "secs", "detail"])
        for r in results:
            w.writerow([r["tier"], r["url"], r["outcome"], r["reason"] or "",
                        f"{r['secs']:.2f}", r["detail"]])


# --------------------------------------------------------------------------- main
def resolve_targets(args):
    targets = []
    if args.target == "all":
        targets = list(TIERS.values())
    else:
        targets = [TIERS[args.target]]
    for u in args.url:
        targets.append(("custom", "custom", u))
    return targets


def main():
    ap = argparse.ArgumentParser(description="FlareSolverr load / stress harness")
    ap.add_argument("endpoint", nargs="?",
                    default=os.environ.get("FLARESOLVERR_URL", "http://localhost:8191/v1"))
    ap.add_argument("--mode", choices=["burst", "ramp", "soak"], default="burst")
    ap.add_argument("--concurrency", type=int, default=5)
    ap.add_argument("--requests", type=int, default=20, help="total requests (burst)")
    ap.add_argument("--ramp", default="1,2,5,10,20", help="concurrency steps (ramp)")
    ap.add_argument("--per-step", type=int, default=10, help="requests per ramp step")
    ap.add_argument("--duration", type=int, default=300, help="seconds (soak)")
    ap.add_argument("--target", choices=["solve", "soft", "turnstile", "all"],
                    default="solve", help="which demo tier to hit (default: solve)")
    ap.add_argument("--url", action="append", default=[],
                    help="add a custom target URL (repeatable)")
    ap.add_argument("--timeout-ms", type=int,
                    default=int(os.environ.get("MAX_TIMEOUT_MS", "60000")))
    ap.add_argument("--docker-stats", metavar="CONTAINER",
                    help="sample docker stats for this container during the run")
    ap.add_argument("--csv", help="write per-request results to this CSV")
    args = ap.parse_args()

    targets = resolve_targets(args)
    print()
    print(f"  endpoint     {args.endpoint}")
    print(f"  mode         {args.mode}")
    print(f"  targets      {', '.join(t[1] for t in targets)}")
    print(f"  budget       {args.timeout_ms/1000:.0f}s/request")

    before = fetch_stats_json(args.endpoint)
    sampler = None
    if args.docker_stats:
        sampler = DockerSampler(args.docker_stats)
        sampler.start()

    all_results = []
    if args.mode == "burst":
        print(f"  plan         {args.requests} requests @ {args.concurrency} concurrent")
        res, wall = run_burst(args.endpoint, targets, args.requests,
                              args.concurrency, args.timeout_ms)
        all_results = res
        print_summary(f"burst  (conc {args.concurrency})", summarize(res, wall))

    elif args.mode == "ramp":
        levels = [int(x) for x in args.ramp.split(",") if x.strip()]
        print(f"  plan         ramp {levels}, {args.per_step} req/level")
        print_ramp_header()
        for conc in levels:
            res, wall = run_burst(args.endpoint, targets, args.per_step,
                                  conc, args.timeout_ms)
            all_results += res
            print_ramp_row(conc, summarize(res, wall))

    else:  # soak
        print(f"  plan         soak {args.duration}s @ {args.concurrency} concurrent")
        res, wall = run_soak(args.endpoint, targets, args.concurrency,
                             args.duration, args.timeout_ms)
        all_results = res
        print_summary(f"soak  ({args.duration}s @ conc {args.concurrency})",
                      summarize(res, wall))

    if sampler:
        sampler.stop()
        sampler.join(timeout=5)
        if sampler.ok:
            print(f"\n  docker       peak mem {sampler.max_mem_mb:.0f} MB   "
                  f"peak cpu {sampler.max_cpu:.0f}%   "
                  f"peak procs {sampler.max_chrome or 'n/a'}")
        else:
            print(f"\n  docker       could not read stats for '{args.docker_stats}' "
                  f"(wrong name or docker not on PATH)")

    after = fetch_stats_json(args.endpoint)
    if before and after:
        d = lambda k: after.get(k, 0) - before.get(k, 0)
        print(f"\n  server /stats delta:  requests +{d('requests')}  "
              f"solved +{d('solved')}  cache_hits +{d('cache_hits')}  "
              f"failed +{d('failed')}")

    if args.csv:
        dump_csv(args.csv, all_results)
        print(f"\n  wrote {len(all_results)} rows -> {args.csv}")
    print()


if __name__ == "__main__":
    main()
