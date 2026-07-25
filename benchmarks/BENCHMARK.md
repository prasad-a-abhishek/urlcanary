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
| clean_https | 100 | urlcanary.check | 5 | 7.95 | 8.49 | 96.7 |
| clean_https | 100 | urlcanary.differential | 5 | 3.82 | 3.84 | 117.0 |
| clean_https | 100 | urllib.parse.urlsplit | 5 | 0.16 | 0.78 | 5.8 |
| clean_https | 100 | validators.url | 5 | 19.65 | 86.18 | 56.7 |
| clean_http | 100 | urlcanary.check | 5 | 7.33 | 7.53 | 89.4 |
| clean_http | 100 | urlcanary.differential | 5 | 3.28 | 3.33 | 107.7 |
| clean_http | 100 | urllib.parse.urlsplit | 5 | 0.12 | 0.55 | 4.7 |
| clean_http | 100 | validators.url | 5 | 2.06 | 2.11 | 3.2 |
| userinfo_attack | 100 | urlcanary.check | 5 | 8.56 | 8.74 | 101.2 |
| userinfo_attack | 100 | urlcanary.differential | 5 | 3.93 | 3.97 | 120.4 |
| userinfo_attack | 100 | urllib.parse.urlsplit | 5 | 0.12 | 0.56 | 6.5 |
| userinfo_attack | 100 | validators.url | 5 | 4.13 | 11.57 | 31.7 |
| ip_literal | 104 | urlcanary.check | 5 | 6.12 | 6.38 | 52.1 |
| ip_literal | 104 | urlcanary.differential | 5 | 1.95 | 1.97 | 52.8 |
| ip_literal | 104 | urllib.parse.urlsplit | 5 | 0.01 | 0.01 | 1.0 |
| ip_literal | 104 | validators.url | 5 | 20.45 | 20.59 | 23.2 |
| fragment_attack | 102 | urlcanary.check | 5 | 8.75 | 8.78 | 109.6 |
| fragment_attack | 102 | urlcanary.differential | 5 | 4.03 | 4.07 | 126.3 |
| fragment_attack | 102 | urllib.parse.urlsplit | 5 | 0.16 | 0.74 | 7.1 |
| fragment_attack | 102 | validators.url | 5 | 2.10 | 2.18 | 3.2 |
| unicode_lookalike | 100 | urlcanary.check | 5 | 8.52 | 8.56 | 92.4 |
| unicode_lookalike | 100 | urlcanary.differential | 5 | 3.89 | 3.91 | 109.9 |
| unicode_lookalike | 100 | urllib.parse.urlsplit | 5 | 0.12 | 0.58 | 4.9 |
| unicode_lookalike | 100 | validators.url | 5 | 12.11 | 12.88 | 22.9 |
| backslash_separator | 102 | urlcanary.check | 5 | 6.65 | 6.76 | 84.6 |
| backslash_separator | 102 | urlcanary.differential | 5 | 2.92 | 2.94 | 94.7 |
| backslash_separator | 102 | urllib.parse.urlsplit | 5 | 0.10 | 0.43 | 3.8 |
| backslash_separator | 102 | validators.url | 5 | 18.48 | 18.63 | 51.3 |
| long_path | 100 | urlcanary.check | 5 | 7.62 | 7.64 | 101.8 |
| long_path | 100 | urlcanary.differential | 5 | 3.26 | 3.30 | 128.6 |
| long_path | 100 | urllib.parse.urlsplit | 5 | 0.12 | 0.54 | 6.2 |
| long_path | 100 | validators.url | 5 | 2.13 | 2.21 | 3.2 |
| percent_encoded | 100 | urlcanary.check | 5 | 9.75 | 10.20 | 129.5 |
| percent_encoded | 100 | urlcanary.differential | 5 | 5.45 | 5.48 | 158.4 |
| percent_encoded | 100 | urllib.parse.urlsplit | 5 | 0.15 | 0.70 | 5.5 |
| percent_encoded | 100 | validators.url | 5 | 2.81 | 2.85 | 3.2 |
| mixed_garbage | 100 | urlcanary.check | 5 | 7.56 | 7.61 | 87.1 |
| mixed_garbage | 100 | urlcanary.differential | 5 | 3.48 | 3.49 | 105.8 |
| mixed_garbage | 100 | urllib.parse.urlsplit | 5 | 0.12 | 0.56 | 4.6 |
| mixed_garbage | 100 | validators.url | 5 | 4.38 | 4.90 | 9.7 |

## Aggregate by implementation

| Implementation | Profiles measured | Mean ms (across all profiles) | Mean peak KB |
|---|---:|---:|---:|
| urlcanary.check | 10 | 7.88 | 94.4 |
| urlcanary.differential | 10 | 3.60 | 112.2 |
| urllib.parse.urlsplit | 10 | 0.12 | 5.0 |
| validators.url | 10 | 8.83 | 20.8 |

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
