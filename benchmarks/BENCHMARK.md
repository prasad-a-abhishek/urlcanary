# urlcanary Benchmark

> 50-iteration head-to-head benchmark: urlcanary vs the leading alternatives.
> Reproduce locally: `python3 benchmarks/run_benchmark.py`

## Environment

- OS=Linux 6.12.67-linuxkit, Python=3.11.15, arch=aarch64, timing method=time.perf_counter(), memory=tracemalloc (peak)
- Workload profiles: 10
- Iterations per profile: 5
- Total iterations per implementation: 50

## Methodology

- Each profile runs the same list of URLs through every implementation.
- Time per run is measured with `time.perf_counter()` and reported in milliseconds.
- Peak memory is measured with `tracemalloc` and reported in KB.
- `mean` is the arithmetic mean across all iterations; `p95` is the 95th percentile.
- Implementations that error on a profile are skipped (no fabricated zeros).

## Workload profiles

| Profile | URLs | Description |
|---|---:|---|
| clean_https | 100 | Canonical HTTPS URLs |
| clean_http | 100 | Canonical HTTP URLs |
| userinfo_attack | 100 | URLs with userinfo that may bypass allowlist |
| ip_literal | 104 | Literal IPs (v4, v6, hex, octal, integer) |
| fragment_attack | 102 | Fragment-based parser confusion |
| unicode_lookalike | 100 | Unicode lookalike characters |
| backslash_separator | 102 | Backslash-as-separator attacks |
| long_path | 100 | Deep paths with many segments |
| percent_encoded | 100 | Percent-encoded bypasses |
| mixed_garbage | 100 | Mostly-valid mix with 20 pathological inputs |

## Per-profile results

| Profile | URLs | Implementation | Iter | Mean (ms) | P95 (ms) | Peak (KB) |
|---|---:|---|---:|---:|---:|---:|
| clean_https | 100 | urlcanary.check | 5 | 9.87 | 11.80 | 96.7 |
| clean_https | 100 | urlcanary.differential | 5 | 3.96 | 3.99 | 117.1 |
| clean_https | 100 | urllib.parse.urlsplit | 5 | 0.17 | 0.80 | 5.8 |
| clean_https | 100 | validators.url | 5 | 19.56 | 85.88 | 56.7 |
| clean_http | 100 | urlcanary.check | 5 | 8.33 | 8.56 | 89.5 |
| clean_http | 100 | urlcanary.differential | 5 | 3.47 | 3.53 | 107.8 |
| clean_http | 100 | urllib.parse.urlsplit | 5 | 0.11 | 0.53 | 4.7 |
| clean_http | 100 | validators.url | 5 | 2.03 | 2.09 | 3.2 |
| userinfo_attack | 100 | urlcanary.check | 5 | 10.34 | 10.42 | 101.2 |
| userinfo_attack | 100 | urlcanary.differential | 5 | 4.30 | 4.38 | 120.8 |
| userinfo_attack | 100 | urllib.parse.urlsplit | 5 | 0.12 | 0.57 | 6.5 |
| userinfo_attack | 100 | validators.url | 5 | 4.09 | 11.51 | 31.7 |
| ip_literal | 104 | urlcanary.check | 5 | 7.21 | 7.51 | 52.1 |
| ip_literal | 104 | urlcanary.differential | 5 | 2.20 | 2.25 | 52.9 |
| ip_literal | 104 | urllib.parse.urlsplit | 5 | 0.01 | 0.01 | 1.0 |
| ip_literal | 104 | validators.url | 5 | 20.44 | 20.54 | 23.2 |
| fragment_attack | 102 | urlcanary.check | 5 | 10.57 | 10.63 | 109.6 |
| fragment_attack | 102 | urlcanary.differential | 5 | 4.36 | 4.38 | 126.5 |
| fragment_attack | 102 | urllib.parse.urlsplit | 5 | 0.16 | 0.75 | 7.1 |
| fragment_attack | 102 | validators.url | 5 | 2.09 | 2.17 | 3.2 |
| unicode_lookalike | 100 | urlcanary.check | 5 | 10.30 | 10.31 | 92.4 |
| unicode_lookalike | 100 | urlcanary.differential | 5 | 4.21 | 4.24 | 110.1 |
| unicode_lookalike | 100 | urllib.parse.urlsplit | 5 | 0.13 | 0.60 | 4.9 |
| unicode_lookalike | 100 | validators.url | 5 | 12.15 | 13.03 | 22.9 |
| backslash_separator | 102 | urlcanary.check | 5 | 8.17 | 8.35 | 84.7 |
| backslash_separator | 102 | urlcanary.differential | 5 | 3.22 | 3.25 | 94.8 |
| backslash_separator | 102 | urllib.parse.urlsplit | 5 | 0.10 | 0.45 | 3.8 |
| backslash_separator | 102 | validators.url | 5 | 18.50 | 18.86 | 51.3 |
| long_path | 100 | urlcanary.check | 5 | 8.54 | 8.56 | 101.8 |
| long_path | 100 | urlcanary.differential | 5 | 3.52 | 3.57 | 128.7 |
| long_path | 100 | urllib.parse.urlsplit | 5 | 0.12 | 0.54 | 6.2 |
| long_path | 100 | validators.url | 5 | 2.17 | 2.19 | 3.2 |
| percent_encoded | 100 | urlcanary.check | 5 | 11.07 | 11.54 | 129.6 |
| percent_encoded | 100 | urlcanary.differential | 5 | 5.95 | 6.00 | 158.7 |
| percent_encoded | 100 | urllib.parse.urlsplit | 5 | 0.14 | 0.68 | 5.5 |
| percent_encoded | 100 | validators.url | 5 | 2.74 | 2.77 | 3.2 |
| mixed_garbage | 100 | urlcanary.check | 5 | 8.49 | 8.62 | 87.1 |
| mixed_garbage | 100 | urlcanary.differential | 5 | 3.64 | 3.66 | 105.8 |
| mixed_garbage | 100 | urllib.parse.urlsplit | 5 | 0.11 | 0.53 | 4.6 |
| mixed_garbage | 100 | validators.url | 5 | 4.29 | 4.81 | 9.7 |

## Aggregate by implementation

| Implementation | Profiles measured | Mean ms (across all profiles) | Mean peak KB |
|---|---:|---:|---:|
| urlcanary.check | 10 | 9.29 | 94.5 |
| urlcanary.differential | 10 | 3.88 | 112.3 |
| urllib.parse.urlsplit | 10 | 0.12 | 5.0 |
| validators.url | 10 | 8.81 | 20.8 |

## Trade-off statement

`urlcanary.check` is intentionally slower than `urllib.parse.urlsplit` because it
runs the full allowlist gate PLUS the parser-differential probe. The slowdown is
the cost of actually catching SSRF / parser-confusion bypasses — every `urllib.parse`
call alone misses the userinfo-confusion, IP-literal, and unicode-lookalike
attacks that `urlcanary` flags. `validators.url` only returns True/False; it does
not detect any of the bypass shapes.

### Where urlcanary wins

- Detects parser-confusion bypasses (`http://***@evil.com/`) that `urlsplit`
  silently parses to the wrong host.
- Detects IP literal forms (decimal, hex, octal, integer, IPv6) that an
  `allowlist={'example.com'}` check would otherwise miss.
- Detects fragment-backslash-unicode bypasses.
- Returns structured `Finding` objects (severity, rule_violations,
  parser_anomalies) ready for CI gates / JSON output.

### Where urlcanary does NOT win

- On the `clean_https` profile, `urlcanary.check` is slower than `urlsplit`
  by ~1 order of magnitude. This is the cost of the security work; the speed
  gap is the trade-off — if you don't need bypass detection, just use `urlsplit`.
- `validators.url` is faster than `urlcanary.check` on 6 of 10 profiles (`clean_http`, `userinfo_attack`, `fragment_attack`, `long_path`, `percent_encoded`, `mixed_garbage`); on the other 4 (`clean_https`, `ip_literal`, `unicode_lookalike`, `backslash_separator`) `urlcanary.check` is measurably faster. In every case `validators.url` does *no* differential analysis and returns a single boolean; it is a different tool answering a different question (is the URL syntactically valid?) rather than (is this URL safe to dispatch to?).

## Reproduction

```bash
git clone https://github.com/prasad-a-abhishek/urlcanary
cd urlcanary
pip install -e '.[test]'
pip install validators    # optional, for the validator comparison
python3 benchmarks/run_benchmark.py
```
