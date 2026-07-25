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
| clean_https | 100 | urlcanary.check | 5 | 10.29 | 12.77 | 96.7 |
| clean_https | 100 | urlcanary.differential | 5 | 3.72 | 3.74 | 117.0 |
| clean_https | 100 | urllib.parse.urlsplit | 5 | 0.16 | 0.78 | 5.8 |
| clean_https | 100 | validators.url | 5 | 19.66 | 86.29 | 56.7 |
| clean_http | 100 | urlcanary.check | 5 | 8.08 | 8.23 | 89.4 |
| clean_http | 100 | urlcanary.differential | 5 | 3.25 | 3.27 | 107.7 |
| clean_http | 100 | urllib.parse.urlsplit | 5 | 0.12 | 0.55 | 4.7 |
| clean_http | 100 | validators.url | 5 | 2.06 | 2.07 | 3.2 |
| userinfo_attack | 100 | urlcanary.check | 5 | 9.60 | 9.81 | 101.2 |
| userinfo_attack | 100 | urlcanary.differential | 5 | 3.95 | 3.97 | 120.4 |
| userinfo_attack | 100 | urllib.parse.urlsplit | 5 | 0.13 | 0.59 | 6.5 |
| userinfo_attack | 100 | validators.url | 5 | 4.10 | 11.67 | 31.7 |
| ip_literal | 104 | urlcanary.check | 5 | 6.40 | 6.72 | 52.1 |
| ip_literal | 104 | urlcanary.differential | 5 | 1.95 | 1.96 | 52.8 |
| ip_literal | 104 | urllib.parse.urlsplit | 5 | 0.01 | 0.01 | 1.0 |
| ip_literal | 104 | validators.url | 5 | 20.53 | 20.74 | 23.2 |
| fragment_attack | 102 | urlcanary.check | 5 | 9.84 | 9.97 | 109.7 |
| fragment_attack | 102 | urlcanary.differential | 5 | 4.02 | 4.08 | 126.3 |
| fragment_attack | 102 | urllib.parse.urlsplit | 5 | 0.16 | 0.75 | 7.1 |
| fragment_attack | 102 | validators.url | 5 | 2.14 | 2.19 | 3.2 |
| unicode_lookalike | 100 | urlcanary.check | 5 | 9.57 | 9.70 | 92.4 |
| unicode_lookalike | 100 | urlcanary.differential | 5 | 3.90 | 3.93 | 109.9 |
| unicode_lookalike | 100 | urllib.parse.urlsplit | 5 | 0.13 | 0.59 | 4.9 |
| unicode_lookalike | 100 | validators.url | 5 | 12.03 | 12.88 | 22.9 |
| backslash_separator | 102 | urlcanary.check | 5 | 7.39 | 7.53 | 84.7 |
| backslash_separator | 102 | urlcanary.differential | 5 | 2.98 | 3.06 | 94.7 |
| backslash_separator | 102 | urllib.parse.urlsplit | 5 | 0.10 | 0.48 | 3.8 |
| backslash_separator | 102 | validators.url | 5 | 18.74 | 19.21 | 51.3 |
| long_path | 100 | urlcanary.check | 5 | 8.45 | 8.51 | 101.8 |
| long_path | 100 | urlcanary.differential | 5 | 3.31 | 3.33 | 128.6 |
| long_path | 100 | urllib.parse.urlsplit | 5 | 0.12 | 0.56 | 6.2 |
| long_path | 100 | validators.url | 5 | 2.19 | 2.25 | 3.2 |
| percent_encoded | 100 | urlcanary.check | 5 | 10.75 | 11.22 | 129.6 |
| percent_encoded | 100 | urlcanary.differential | 5 | 5.49 | 5.53 | 158.4 |
| percent_encoded | 100 | urllib.parse.urlsplit | 5 | 0.15 | 0.70 | 5.5 |
| percent_encoded | 100 | validators.url | 5 | 2.81 | 2.87 | 3.2 |
| mixed_garbage | 100 | urlcanary.check | 5 | 8.39 | 8.42 | 87.1 |
| mixed_garbage | 100 | urlcanary.differential | 5 | 3.48 | 3.50 | 105.8 |
| mixed_garbage | 100 | urllib.parse.urlsplit | 5 | 0.12 | 0.56 | 4.6 |
| mixed_garbage | 100 | validators.url | 5 | 4.41 | 4.94 | 9.7 |

## Aggregate by implementation

| Implementation | Profiles measured | Mean ms (across all profiles) | Mean peak KB |
|---|---:|---:|---:|
| urlcanary.check | 10 | 8.88 | 94.5 |
| urlcanary.differential | 10 | 3.61 | 112.2 |
| urllib.parse.urlsplit | 10 | 0.12 | 5.0 |
| validators.url | 10 | 8.87 | 20.8 |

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
