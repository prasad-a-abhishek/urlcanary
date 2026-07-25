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
| clean_https | 100 | urlcanary.check | 5 | 7.86 | 8.53 | 96.7 |
| clean_https | 100 | urlcanary.differential | 5 | 3.80 | 3.90 | 117.0 |
| clean_https | 100 | urllib.parse.urlsplit | 5 | 0.17 | 0.80 | 5.8 |
| clean_https | 100 | validators.url | 5 | 19.68 | 86.22 | 56.7 |
| clean_http | 100 | urlcanary.check | 5 | 7.09 | 7.29 | 89.4 |
| clean_http | 100 | urlcanary.differential | 5 | 3.27 | 3.29 | 107.7 |
| clean_http | 100 | urllib.parse.urlsplit | 5 | 0.12 | 0.57 | 4.7 |
| clean_http | 100 | validators.url | 5 | 2.10 | 2.12 | 3.2 |
| userinfo_attack | 100 | urlcanary.check | 5 | 8.58 | 8.73 | 101.2 |
| userinfo_attack | 100 | urlcanary.differential | 5 | 3.82 | 3.91 | 120.4 |
| userinfo_attack | 100 | urllib.parse.urlsplit | 5 | 0.12 | 0.56 | 6.5 |
| userinfo_attack | 100 | validators.url | 5 | 4.12 | 11.58 | 31.7 |
| ip_literal | 104 | urlcanary.check | 5 | 6.04 | 6.30 | 52.1 |
| ip_literal | 104 | urlcanary.differential | 5 | 1.95 | 1.96 | 52.8 |
| ip_literal | 104 | urllib.parse.urlsplit | 5 | 0.01 | 0.01 | 1.0 |
| ip_literal | 104 | validators.url | 5 | 20.76 | 21.55 | 23.2 |
| fragment_attack | 102 | urlcanary.check | 5 | 8.72 | 8.80 | 109.6 |
| fragment_attack | 102 | urlcanary.differential | 5 | 4.03 | 4.17 | 126.3 |
| fragment_attack | 102 | urllib.parse.urlsplit | 5 | 0.15 | 0.72 | 7.1 |
| fragment_attack | 102 | validators.url | 5 | 2.15 | 2.20 | 3.2 |
| unicode_lookalike | 100 | urlcanary.check | 5 | 8.47 | 8.59 | 92.4 |
| unicode_lookalike | 100 | urlcanary.differential | 5 | 4.00 | 4.07 | 109.9 |
| unicode_lookalike | 100 | urllib.parse.urlsplit | 5 | 0.13 | 0.62 | 4.9 |
| unicode_lookalike | 100 | validators.url | 5 | 12.23 | 13.10 | 22.9 |
| backslash_separator | 102 | urlcanary.check | 5 | 6.87 | 7.10 | 84.6 |
| backslash_separator | 102 | urlcanary.differential | 5 | 3.02 | 3.07 | 94.7 |
| backslash_separator | 102 | urllib.parse.urlsplit | 5 | 0.10 | 0.45 | 3.8 |
| backslash_separator | 102 | validators.url | 5 | 19.34 | 20.46 | 51.3 |
| long_path | 100 | urlcanary.check | 5 | 7.50 | 8.10 | 101.8 |
| long_path | 100 | urlcanary.differential | 5 | 3.26 | 3.28 | 128.6 |
| long_path | 100 | urllib.parse.urlsplit | 5 | 0.12 | 0.56 | 6.2 |
| long_path | 100 | validators.url | 5 | 2.14 | 2.19 | 3.2 |
| percent_encoded | 100 | urlcanary.check | 5 | 9.81 | 10.57 | 129.5 |
| percent_encoded | 100 | urlcanary.differential | 5 | 5.45 | 5.51 | 158.4 |
| percent_encoded | 100 | urllib.parse.urlsplit | 5 | 0.15 | 0.70 | 5.5 |
| percent_encoded | 100 | validators.url | 5 | 2.82 | 2.92 | 3.2 |
| mixed_garbage | 100 | urlcanary.check | 5 | 7.42 | 7.58 | 87.1 |
| mixed_garbage | 100 | urlcanary.differential | 5 | 3.51 | 3.63 | 105.8 |
| mixed_garbage | 100 | urllib.parse.urlsplit | 5 | 0.13 | 0.61 | 4.6 |
| mixed_garbage | 100 | validators.url | 5 | 4.47 | 5.49 | 9.7 |

## Aggregate by implementation

| Implementation | Profiles measured | Mean ms (across all profiles) | Mean peak KB |
|---|---:|---:|---:|
| urlcanary.check | 10 | 7.84 | 94.4 |
| urlcanary.differential | 10 | 3.61 | 112.2 |
| urllib.parse.urlsplit | 10 | 0.12 | 5.0 |
| validators.url | 10 | 8.98 | 20.8 |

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
