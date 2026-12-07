# bench — test & stress tools

Two zero-dependency scripts (standard library only, Python 3.8+) for exercising a
running FlareSolverr instance. Point them at your `/v1` endpoint.

## `cf_bench.py` — quick smoke test

Escalating pass/fail check across a few Cloudflare challenge tiers. Use it to confirm
a build actually solves live challenges.

```bash
python bench/cf_bench.py http://localhost:8191/v1
# add your own CF-protected indexer URLs to really prove it:
python bench/cf_bench.py http://localhost:8191/v1 https://your-indexer.example/
```

A `PASS solved` row means it hit a real "Just a moment…" challenge and cleared it.

## `cf_stress.py` — load / stress harness

Finds the ceiling: concurrent-solve capacity, latency distribution under load,
throughput, and stability over time. Three modes:

```bash
# burst: N requests at a fixed concurrency
python bench/cf_stress.py http://localhost:8191/v1

# ramp: step concurrency to find where it breaks
python bench/cf_stress.py http://localhost:8191/v1 --mode ramp --ramp 1,2,3,5,8 --docker-stats fs-sm

# soak: hold load for a while to catch leaks / zombie Chromes
python bench/cf_stress.py http://localhost:8191/v1 --mode soak --concurrency 4 --duration 600
```

It prints success %, p50/p95/p99/max latency, throughput, the classified failure
breakdown, and (with `--docker-stats <container>`) peak RAM / CPU / process count.

### Two things to know

- **The cache masks solver load.** Repeated hits to one domain are cache hits
  (~0 ms), not browser launches. To actually stress the solver, restart the
  container with `COOKIE_CACHE_TTL=0`, or hit several distinct domains
  (`--target all` / multiple `--url`). Put the cache back afterwards.
- **Be a good citizen.** Heavy concurrent load belongs on the CF *demo* endpoints
  (the defaults), not real third-party sites — blasting a real site just gets your
  IP Cloudflare-banned and turns every result into `[ip_banned]`.

### Reading the ceiling

Watch for the concurrency level where success % drops or latency hockey-sticks —
that's saturation. On a CPU-bound box, pure-solve load eventually produces generic
`timeout` failures (the browser can't even finish loading inside the budget), which
is your signal that `MAX_CONCURRENT_SOLVES` should be set at or below that level.
