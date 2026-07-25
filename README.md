# urlcanary

> **A canary in the URL parser: detect SSRF and parser-confusion bypasses before they reach your outbound HTTP client.**

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](./LICENSE)
[![Dependencies: 0](https://img.shields.io/badge/deps-0-brightgreen.svg)](./pyproject.toml)

## Quick Start

```bash
pip install git+https://github.com/prasad-a-abhishek/urlcanary.git
```

```python
from urlcanary import check, Allowlist

rules = Allowlist(
    schemes={"http", "https"},
    hosts={"example.com", "*.example.com"},
    forbid_userinfo=True,
    forbid_ip_literals=True,
)
finding = check("http://***@evil.com/", rules=rules)
# finding.severity    == "critical"   (forbid_userinfo rule fires; raw userinfo is suspicious)
# finding.rule_violations == ["forbid_userinfo", "host_not_in_allowlist"]
# finding.userinfo    == "***"
# finding.host        == "evil.com"
# finding.recommendation == "reject"
# finding.parser_anomalies is empty for this input because both urlsplit and urlparse
# agree on hostname="evil.com"; the danger is the rule bypass, not the parser diff.
```

## ⚡ Performance & Benchmarks

50-iteration head-to-head benchmark comparing `urlcanary.check` / `urlcanary.differential`
against the alternatives every Python program reaches for first: `urllib.parse.urlsplit`
(the low-level parser everyone uses) and `validators.url` (the closest popular validator).

Reproduce locally:

```bash
pip install validators   # optional, for the validator comparison
python3 benchmarks/run_benchmark.py
```

Full table: [`benchmarks/BENCHMARK.md`](./benchmarks/BENCHMARK.md).

### Aggregate (mean across 10 workload profiles, 5 runs each)

These numbers are generated from the latest `benchmarks/BENCHMARK.md` run on this
machine; the values may drift ±5–10% between runs. Re-run the benchmark to regenerate
the table:

| Implementation | Mean (ms) per 100 URLs | Peak (KB) | Detects parser-confusion? | Detects IP-literal bypass? |
|---|---:|---:|:---:|:---:|
| urlcanary.check | 9.3 | 95 | yes | yes |
| urlcanary.differential | 3.9 | 112 | yes | no |
| urllib.parse.urlsplit | 0.1 | 5 | no | no |
| validators.url | 8.8 | 21 | no | no |

**Trade-off:** `urlcanary.check` is roughly two orders of magnitude slower than
`urlsplit` because it runs the full allowlist gate *plus* the parser-differential
probe. The slowdown is the cost of catching SSRF / parser-confusion bypasses — every
`urlsplit` call alone misses them. `validators.url` is comparable in speed on most
profiles but returns only a boolean and does no differential analysis; on the
`clean_https`, `ip_literal`, `unicode_lookalike`, and `backslash_separator` profiles
it is measurably *slower* than `urlcanary.check` (see `benchmarks/BENCHMARK.md`).

## Why urlcanary?

Python's `urllib.parse` is the only URL parser available to every Python program
on the planet, and its docs themselves say:

> *"The `urlsplit()` and `urlparse()` APIs do not perform validation of inputs. They may not raise errors on inputs that other applications consider invalid. They may also succeed on some inputs that might not be considered URLs elsewhere. … We recommend that users of these APIs where the values may be used anywhere with security implications code defensively."*
> — [docs.python.org/3/library/urllib.parse.html](https://docs.python.org/3/library/urllib.parse.html)

That "code defensively" footnote is the problem every Python team has to solve
in isolation. `urlcanary` solves it once:

- **`http://***@evil.com/`** — both `urlsplit().hostname` and `urlparse().hostname`
  return `'evil.com'`, but the raw userinfo segment is `***`, which a naive
  allowlist that pattern-matches on the substring before `@` would silently
  accept. `urlcanary.check` flags `forbid_userinfo` as `critical` once the
  rule is enabled; `urlcanary.differential` flags `userinfo_confusion` on
  the suspicious userinfo even without the rule.
- **Percent-encoded host bypass** — `http://google.com%2eevil.com/` parses
  with `urlsplit` to hostname `google.com%2eevil.com` (which an allowlist on
  `google.com` misses), but the percent-decoded re-parse shows the actual
  host is `google.com.evil.com`. `urlcanary.differential` flags the
  three-way `hostname` disagreement as `critical`.
- **Decimal/hex/octal IP literals** — `0x7f000001`, `2130706433`, `0177.0.0.1`
  are all forms of `127.0.0.1` that an allowlist on `example.com` would miss.
  `urlcanary` catches them all under `forbid_ip_literals`.
- **Unicode lookalikes** — `exаmple.com` (Cyrillic 'а') is not `example.com`.
  `urlcanary` flags the non-ASCII host.

The competitive landscape:

| Tool | Approach | Gap |
|---|---|---|
| `urllib.parse` | The parser everyone uses | Docs explicitly recommend not trusting it for security |
| `validators.url` | True/False syntax check | No differential, no allowlist, no batch |
| `rfc3986` | Stricter RFC 3986 parser | Still no allowlist, no differential, no rule engine |
| `bl4ck0w1/diffURL` | Parser-diff demo | 1★, dormant, no allowlist, no CLI gate |
| `PayloadsAllTheThings` | Markdown list of bypass strings | Not a program; copy-paste by hand |
| **urlcanary** | Allowlist + parser-differential + JSON output | Empty seat filled |

## Key Features

- **Allowlist gate** — schemes, hosts (with wildcards), ports, userinfo,
  IP literals, backslash, control chars, all opt-in/out.
- **Parser differential** — compares `urlsplit`, `urlparse`, and a
  percent-decode round-trip. Flags disagreement as `critical`/`high`/`medium`.
- **IP literal detection** — `127.0.0.1`, `0x7f000001`, `2130706433`,
  `0177.0.0.1`, `[::1]`, `[fe80::1]`, `localhost`, `*.localhost`,
  `*.localdomain`.
- **CLI gate** — `urlcanary urls.txt --rules rules.json --exit-code --deny-on critical`
  drops into CI as a pre-deploy step.
- **JSON output** — schema-stable `Finding` objects with `severity`,
  `rule_violations`, `parser_anomalies`, `ip_literal_kind`, `recommendation`.
- **Fuzz** — generate N mutated URLs from a seed that preserve the
  visual host, so you can replay them against your own filters.
- **Zero runtime dependencies** — pure Python stdlib. Tested on Python 3.11+.

## Library API

```python
from urlcanary import check, Allowlist, differential, scan, fuzz, Finding
```

### `check(url, rules=None) -> Finding`

```python
from urlcanary import check, Allowlist

rules = Allowlist(
    schemes={"http", "https"},
    hosts={"example.com", "*.example.com"},
    ports={80, 443},
    forbid_userinfo=True,
    forbid_ip_literals=True,
    forbid_backslash=True,
    forbid_control_chars=True,
    forbid_uppercase_host=False,
    forbid_non_default_ports=False,
)

finding = check("https://EXAMPLE.com:443/path?x=1", rules=rules)
# finding.severity == "ok"
# finding.host    == "example.com"
```

### `differential(url) -> Differential`

```python
from urlcanary import differential

diff = differential("http://***@evil.com/")
# diff.urlsplit.hostname == "evil.com"
# diff.urlparse.hostname == "google.com"
# diff.disagreement      == {"userinfo_confusion", ...}
# diff.severity          == "critical"
```

### `scan(urls, rules=None) -> list[Finding]`

```python
from urlcanary import scan

results = scan([
    "https://a",
    "http://b#@c",
    "javascript:alert(1)",
], rules=rules)
# results -> list[Finding], one per input URL, in input order
```

### `fuzz(seed, count=50, seed_rng=None) -> list[str]`

```python
from urlcanary import fuzz

corpus = fuzz("https://example.com", count=50)
# 50 URLs, each preserving the visual host "example.com"
```

### `scan_file(path, rules=None) -> list[Finding]`

```python
from urlcanary import scan_file

findings = scan_file("urls.txt", rules=rules)
# urls.txt: one URL per line
```

## CLI

```bash
# Single URL
urlcanary "http://***@evil.com/"

# File of URLs
urlcanary urls.txt --rules rules.json --format json --exit-code

# CI gate
urlcanary urls.txt --rules rules.json --deny-on critical

# Generate a bypass corpus
urlcanary fuzz --seed "https://example.com" --count 50 --output corpus.txt

# Read from stdin
cat urls.txt | urlcanary -

# Exit codes
# 0 = all clean
# 1 = at least one finding
# 2 = parse error
# 3 = bad rules file
```

### Rules JSON schema

```json
{
  "schemes": ["http", "https"],
  "hosts": ["example.com", "*.example.com"],
  "ports": [80, 443],
  "forbid_userinfo": true,
  "forbid_ip_literals": true,
  "forbid_backslash": true,
  "forbid_control_chars": true,
  "forbid_uppercase_host": false,
  "forbid_null_bytes": false,
  "forbid_non_default_ports": false
}
```

## Residual input-validation limitations

`urlcanary` is a *parser-differential + allowlist gate*, not a general URL syntax
validator. The following malformed inputs are **not** caught by `check()` and are
documented here so callers can layer additional validation if they need it:

- **Hostless malformed strings** — bare whitespace (`" "`), `@` alone
  (`"@"`), trailing `://` with no authority (`"http://"`), and scheme-relative
  paths (`"//example.com/path"`) currently produce `ok` under the default
  allowlist. They are *not* URLs a security gate would normally dispatch, but a
  caller that wants strict rejection should pre-screen for a non-empty host.
- **No URL-length cap.** A URL with 100,019 characters still completes without
  exception and may be `ok` if the host is allowlisted. Callers that care about
  maximum-length DOS should reject inputs over their own limit.
- **Orange-Tsai canonical payload** — `http://google.com:80+&@evil.com:22/#+@google.com:80/`
  is caught by the rule engine (`forbid_userinfo=True`, `userinfo_confusion`
  parser-anomaly) but is not flagged by the parser differential alone on every
  parser pairing; rely on the rule engine, not the differential, for it.
- **Hostless fuzz seeds** — `fuzz()` cannot preserve a visual host on
  hostless inputs (e.g. `javascript:alert(1)`); it returns an empty list.
  Always seed `fuzz()` with a URL that has a visible authority component.

## Out of scope

`urlcanary` is intentionally a *check* — it does not fetch, redirect, perform
DNS, or open sockets. There is no `urllib.request`, no `socket`, no `requests`.
This is a test-enforced invariant so the library can run as a request gate in
an air-gapped CI runner.

- No outbound HTTP client
- No DNS resolver
- No IP-geolocation / threat-intelligence feed
- No HTML scraping / page-rewrite
- No WHATWG browser-grade parser (we use `urllib.parse` as the source of truth)
- No WAF / reverse proxy
- No web UI / dashboard
- No SQL store / persistent log of findings
- No non-Python implementation

## License

MIT — see [LICENSE](./LICENSE).