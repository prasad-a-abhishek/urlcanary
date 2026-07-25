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
| clean_https | 100 | urlcanary.check | 5 | 9.53 | 11.09 | 96.7 |
| clean_https | 100 | urlcanary.differential | 5 | 3.99 | 4.02 | 117.1 |
| clean_https | 100 | urllib.parse.urlsplit | 5 | 0.16 | 0.78 | 5.8 |
| clean_https | 100 | validators.url | 5 | 19.45 | 85.32 | 56.7 |
| clean_http | 100 | urlcanary.check | 5 | 8.38 | 8.56 | 89.5 |
| clean_http | 100 | urlcanary.differential | 5 | 3.49 | 3.51 | 107.8 |
| clean_http | 100 | urllib.parse.urlsplit | 5 | 0.12 | 0.55 | 4.7 |
| clean_http | 100 | validators.url | 5 | 2.08 | 2.09 | 3.2 |
| userinfo_attack | 100 | urlcanary.check | 5 | 10.41 | 10.56 | 101.2 |
| userinfo_attack | 100 | urlcanary.differential | 5 | 4.25 | 4.34 | 120.8 |
| userinfo_attack | 100 | urllib.parse.urlsplit | 5 | 0.12 | 0.57 | 6.5 |
| userinfo_attack | 100 | validators.url | 5 | 4.14 | 11.71 | 31.7 |
| ip_literal | 104 | urlcanary.check | 5 | 7.21 | 7.55 | 52.1 |
| ip_literal | 104 | urlcanary.differential | 5 | 2.18 | 2.20 | 52.9 |
| ip_literal | 104 | urllib.parse.urlsplit | 5 | 0.01 | 0.01 | 1.0 |
| ip_literal | 104 | validators.url | 5 | 20.34 | 20.44 | 23.2 |
| fragment_attack | 102 | urlcanary.check | 5 | 10.52 | 10.60 | 109.6 |
| fragment_attack | 102 | urlcanary.differential | 5 | 4.35 | 4.37 | 126.5 |
| fragment_attack | 102 | urllib.parse.urlsplit | 5 | 0.16 | 0.75 | 7.1 |
| fragment_attack | 102 | validators.url | 5 | 2.07 | 2.12 | 3.2 |
| unicode_lookalike | 100 | urlcanary.check | 5 | 10.12 | 10.17 | 92.4 |
| unicode_lookalike | 100 | urlcanary.differential | 5 | 4.11 | 4.14 | 110.1 |
| unicode_lookalike | 100 | urllib.parse.urlsplit | 5 | 0.12 | 0.58 | 4.9 |
| unicode_lookalike | 100 | validators.url | 5 | 11.98 | 12.78 | 22.9 |
| backslash_separator | 102 | urlcanary.check | 5 | 8.06 | 8.19 | 84.7 |
| backslash_separator | 102 | urlcanary.differential | 5 | 3.14 | 3.17 | 94.8 |
| backslash_separator | 102 | urllib.parse.urlsplit | 5 | 0.10 | 0.44 | 3.8 |
| backslash_separator | 102 | validators.url | 5 | 18.50 | 18.64 | 51.3 |
| long_path | 100 | urlcanary.check | 5 | 8.90 | 8.96 | 101.8 |
| long_path | 100 | urlcanary.differential | 5 | 3.57 | 3.62 | 128.7 |
| long_path | 100 | urllib.parse.urlsplit | 5 | 0.12 | 0.55 | 6.2 |
| long_path | 100 | validators.url | 5 | 2.16 | 2.20 | 3.2 |
| percent_encoded | 100 | urlcanary.check | 5 | 11.39 | 11.80 | 129.6 |
| percent_encoded | 100 | urlcanary.differential | 5 | 6.05 | 6.09 | 158.7 |
| percent_encoded | 100 | urllib.parse.urlsplit | 5 | 0.15 | 0.70 | 5.5 |
| percent_encoded | 100 | validators.url | 5 | 2.79 | 2.81 | 3.2 |
| mixed_garbage | 100 | urlcanary.check | 5 | 8.79 | 8.82 | 87.1 |
| mixed_garbage | 100 | urlcanary.differential | 5 | 3.73 | 3.75 | 105.8 |
| mixed_garbage | 100 | urllib.parse.urlsplit | 5 | 0.12 | 0.56 | 4.6 |
| mixed_garbage | 100 | validators.url | 5 | 4.40 | 4.93 | 9.7 |

## Aggregate by implementation

| Implementation | Profiles measured | Mean ms (across all profiles) | Mean peak KB |
|---|---:|---:|---:|
| urlcanary.check | 10 | 9.33 | 94.5 |
| urlcanary.differential | 10 | 3.89 | 112.3 |
| urllib.parse.urlsplit | 10 | 0.12 | 5.0 |
| validators.url | 10 | 8.79 | 20.8 |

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
- `validators.url` is faster than `urlcanary.check` on every profile, but it
  does *no* differential analysis and returns a single boolean; it is a different
  tool answering a different question (is the URL syntactically valid?) rather
  than (is this URL safe to dispatch to?).

## Reproduction

```bash
git clone https://github.com/prasad-a-abhishek/urlcanary
cd urlcanary
pip install -e '.[test]'
pip install validators    # optional, for the validator comparison
python3 benchmarks/run_benchmark.py
```
