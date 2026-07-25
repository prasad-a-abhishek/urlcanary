# QA REPORT — urlcanary cycle 04

Date: 2026-07-25
Repository: `/root/projects/urlcanary`
Revision: `8ddf3d0`
QA scope: independent verification after adversarial remediation

## Executive result

urlcanary is useful and its remediated security-critical paths are proven by independent execution, but the repository does not meet its explicit size budget and its README contains materially incorrect API examples and benchmark claims. These are acceptance-contract failures, so this QA pass cannot ship it.

Useful: PASS. The library and installed CLI provide a practical, offline URL allowlist/security gate. Clean URLs pass; userinfo, backslash, malformed-port, obfuscated-IP, and malformed parser inputs return structured findings without uncaught exceptions.

Proven: PASS for behavior. The full suite passed 348/348; 320 distinct `test_*` functions were collected, all 40 named specification criteria map to tests, clean build/install/CLI smoke passed, all required adversarial regressions replayed successfully, and the benchmark reproduced.

Honest: FAIL. README examples index `check()` as though it returns `list[Finding]`, while implementation and tests show it returns one `Finding`. README benchmark aggregate numbers differ from the checked-in benchmark artifact. README also says `validators.url` is faster on every profile, contradicted by the checked-in clean-HTTPS profile. Finally, the repository exceeds the stated 900-LOC budget by a wide margin.

## Test and build evidence

- Full test suite: `python3 -m pytest -q`
  - Result: 348 passed in 0.49s; 0 failures.
- Test-function inventory: 320 distinct test functions.
- Acceptance mapping: 40/40 named criteria found; 0 missing.
- Isolated build: `python3 -m build --wheel --sdist`
  - Result: wheel and sdist built successfully.
  - Non-blocking warning: setuptools deprecates the current license table/classifier representation.
- Clean isolated install:
  - Created a new temporary venv.
  - `pip install --no-cache-dir .` succeeded and built `urlcanary-0.1.0-py3-none-any.whl`.
  - `import urlcanary` reported version 0.1.0.
  - Installed `urlcanary https://example.com` returned `[ok] no findings`.
  - Installed JSON CLI smoke on `http://2130706433` returned high severity, `forbid_ip_literals`, and `ip_literal_kind=ipv4`.

Metadata: tests_passing=348, tests_failing=0, test_functions=320, acceptance_criteria_mapped=40, acceptance_criteria_missing=0

## Acceptance-criterion map

Every named criterion in the specification exists and passed:

1–19: `check()` behavior — canonical URL, fragment/userinfo confusion, backslash, decimal/hex/octal/IPv6 literals, leading-zero port, NULL, case normalization, wildcard semantics, scheme allowlist, empty/None, and userinfo rules.

20–23: `differential()` behavior — fragment hostname confusion, backslash mismatch, data URI handling, and canonical agreement.

24–27: batch/file scan behavior — one result per URL, continuation after parse error, line metadata, and empty input.

28–30: JSON rules — round-trip plus invalid scheme and host rejection.

31–32: fuzz — requested distinct count and visual-host preservation.

33–38: CLI — exit codes 0/1/2/3, JSON differential output, and stdin via `-`.

39: forbidden dependencies/imports.

40: 1,000-URL performance under one second.

## Independent fuzz and boundary checks

Standard fuzz seeds (50 mutations each, deterministic RNG):

- `https://example.com:99999999/`: 50/50 distinct; 0 calls to `check()` raised.
- `https://example.com`: 50/50 distinct; 0 calls to `check()` raised.
- `http://example.com/path`: 50/50 distinct; 0 calls to `check()` raised.

Boundary cases:

- 100,019-character URL: completed without exception and retained the expected allowed host.
- Empty string: critical finding.
- Known residual malformed forms `" "`, `"@"`, `"http://"`, and scheme-relative `"//example.com/path"`: still produce `ok` under the tested allowlist. These were F-6 in the adversarial report and explicitly non-blocking for the remediation task, but they must remain documented limitations because urlcanary is not a general URL syntax validator.

## Adversarial regression replay

F-1 benchmark crash: FIXED. `python3 benchmarks/run_benchmark.py` completed all 10 profiles × 5 runs and wrote `benchmarks/BENCHMARK.md`.

F-3 malformed port exceptions: FIXED. All six replay inputs returned critical Findings without raising:

- `http://example.com:99999999/`
- `http://example.com:-1/`
- `http://example.com:00080abc/`
- `http://example.com:+80/`
- `http://example.com:65536/`
- `http://[::1]:80@google.com/`

F-4 fuzz/check interoperability: FIXED. Fifty mutations from the malformed-port seed replayed through `check()` with zero uncaught exceptions.

F-5 libc IPv4 forms: FIXED. All replayed forms were classified `ipv4` and triggered `forbid_ip_literals`: `127.1`, `127.0.1`, `0.1`, `0.0.1`, `1.2.3`, `10.1`, `192.168.1`, `017700000001`, `017700000000`, and `0177.0.0.1`.

Residual F-6 through F-11 were not remediation blockers. Confirmed relevant residuals: malformed hostless inputs can be `ok`; the canonical Orange-Tsai userinfo payload is caught by rules rather than differential severity; very long URLs have no explicit maximum-length guard; hostless seeds such as `javascript:` cannot produce a host-preserving fuzz corpus.

## Benchmark reproduction

The benchmark completed and regenerated its report. Representative independent results:

- clean HTTPS (100 URLs): check 8.90 ms; differential 3.71 ms; urlsplit 0.16 ms; validators 19.45 ms.
- IP literals (104 URLs): check 6.46 ms; differential 1.96 ms; urlsplit 0.01 ms; validators 21.02 ms.
- percent encoded (100 URLs): check 10.44 ms; differential 5.41 ms; urlsplit 0.14 ms; validators 2.70 ms.

The checked-in report was restored after reproduction so QA did not leave benchmark noise in the repository.

README benchmark honesty defects:

- README aggregate says check 7.6 ms and differential 3.5 ms; checked-in benchmark says 8.82 ms and 3.65 ms.
- README says check is about 70× slower than urlsplit; checked-in aggregates imply about 74×, which is close but should be generated rather than hand-copied.
- README says validators is faster than check on every profile, but checked-in clean-HTTPS numbers are check 8.95 ms versus validators 19.97 ms.

## Dependency, offline, and secret checks

- `pyproject.toml` has `dependencies = []`.
- No requests, httpx, aiohttp, socket, pandas, numpy, or dnspython imports were found in source/tests.
- Tests contain textual checks mentioning `urllib.request`; no runtime source import was found.
- Secret-pattern scan found no committed API keys, private keys, GitHub tokens, or OpenAI-style keys.
- README and LICENSE exist.

## Blocking findings

### B-1 — size budget is violated

Specification limit: at most 900 LOC total, library at most 600, CLI at most 200, types/imports at most 100.

Observed raw Python LOC:

- all `src/urlcanary/*.py`: 1,578
- CLI alone: 319
- library excluding CLI: 1,259

Even allowing reasonable exclusions for comments/imports cannot reconcile these numbers with the explicit caps. The repository therefore fails a named acceptance constraint.

### B-2 — README documents the wrong `check()` return type

README states `check(url, rules=None) -> list[Finding]`, assigns `findings = check(...)`, and accesses `findings[0]`. Actual implementation is `check(...) -> Finding`. A user following Quick Start gets `TypeError: 'Finding' object is not subscriptable`. The specification prose itself is inconsistent, but the shipped README must match the actual public API.

### B-3 — README benchmark claims are stale/contradictory

README aggregate values and the statement that validators is faster on every profile do not match the checked-in generated benchmark. This violates the Honest contract even though the benchmark itself is reproducible.

## Required remediation

1. Bring production code within the specification LOC caps, or revise the specification explicitly before acceptance.
2. Correct every README `check()` example and signature to use a single `Finding` (`finding.severity`, not `findings[0].severity`).
3. Generate README benchmark aggregates from the benchmark artifact or update them atomically; correct the validators comparison.
4. Document residual input-validation limitations: hostless/whitespace malformed strings, no URL-length cap, rule-based rather than differential detection for the canonical Orange-Tsai payload, and hostless fuzz seeds returning no corpus.
5. Optional packaging cleanup: use a modern SPDX license expression and remove the deprecated license classifier/table before setuptools' 2027 deadline.

VERDICT: FIX
