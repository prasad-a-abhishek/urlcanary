"""The core ``check`` and ``scan`` functions.

``check`` parses a single URL with three parsers, compares the parsed
result against an ``Allowlist``, and returns a single ``Finding`` that
captures the worst violation observed.

``scan`` is a batch wrapper that flattens and order-preserves Findings.
"""

from __future__ import annotations

import ipaddress
from typing import Iterable, Sequence
from urllib.parse import urlsplit, urlparse

from .allowlist import Allowlist
from .differential import differential
from .finding import Finding, Severity, max_severity, severity_at_least


# Default ports per scheme; used for ``forbid_non_default_ports``.
DEFAULT_PORTS: dict[str, int] = {
    "http": 80,
    "https": 443,
    "ws": 80,
    "wss": 443,
    "ftp": 21,
    "ssh": 22,
    "gopher": 70,
    "ldap": 389,
}


def _classify_ip_literal(host: str | None) -> str | None:
    """Return "ipv4", "ipv6" or None for a host string.

    urllib.parse strips brackets from ``hostname`` so plain ``::1`` is OK.
    We also catch obfuscated integer / hex / octal IPv4 forms that
    ``urlsplit`` does not de-obfuscate (``0x7f000001``, ``0177.0.0.1``,
    ``2130706433``, etc.) so the ``forbid_ip_literals`` rule fires before
    a downstream user-agent sends them to the kernel where some accept
    one form and not another.
    """
    if not host:
        return None
    # Hostnames that always resolve to loopback: stdlib can't resolve
    # but we can identify them as effectively-an-IP for SSRF defense.
    lower = host.lower().rstrip(".")
    if lower == "localhost" or lower.endswith(".localhost") or lower.endswith(
        ".localdomain"
    ):
        return "ipv4"
    # Detect IPv6: urlsplit already strips brackets, so any string with
    # ":" is likely IPv6. We attempt to parse it as such.
    if ":" in host:
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            # A malformed colon-containing string — not a host we care about.
            # (e.g. ``garbage:::``).
            return None
        if isinstance(addr, ipaddress.IPv6Address):
            return "ipv6"
        return None
    # IPv4 literal — try the obvious form first.
    try:
        addr = ipaddress.ip_address(host)
        if isinstance(addr, ipaddress.IPv4Address):
            return "ipv4"
    except ValueError:
        pass
    # Hex form: 0x7f000001 or 0x7f.0.0.1 (the latter after urlsplit's
    # normaliser may collapse — but we still detect if any segment is
    # 0x-prefixed).
    if host.startswith("0x") or host.startswith("0X"):
        return "ipv4"
    lower_dot = host.lower()
    if any(seg.startswith("0x") for seg in lower_dot.split(".")):
        return "ipv4"
    # Legacy IPv4 text accepted by libc follows inet_aton semantics: one to
    # four numeric components, with decimal, octal, or hex bases. Component
    # widths depend on the number of parts (8.8.8.8, 8.8.16, 8.24, or 32
    # bits). Validate the values so hostname-like numeric strings are not
    # over-classified.
    parts = host.split(".")
    if 1 <= len(parts) <= 4 and all(parts):
        try:
            values = [
                int(p, 16) if p.lower().startswith("0x")
                else int(p, 8) if len(p) > 1 and p.startswith("0")
                else int(p, 10)
                for p in parts
            ]
        except ValueError:
            values = []
        if values:
            limits = {
                1: (0xFFFFFFFF,),
                2: (0xFF, 0xFFFFFF),
                3: (0xFF, 0xFF, 0xFFFF),
                4: (0xFF, 0xFF, 0xFF, 0xFF),
            }[len(values)]
            if all(0 <= value <= limit for value, limit in zip(values, limits)):
                return "ipv4"
    return None


def _has_control_chars(s: str) -> bool:
    return any(ord(c) < 0x20 or ord(c) == 0x7F for c in s)


def _has_backslash(s: str) -> bool:
    return "\\" in s


def _has_null_byte(s: str) -> bool:
    return "\x00" in s


def _host_fingerprint(host: str | None) -> str | None:
    """Return the lowercased host for comparison; None in, None out."""
    return host.lower() if host else None


def _raw_host_from_url(url: str) -> str | None:
    """Extract the host portion of ``url`` exactly as written.

    This is needed when the rule cares about the *visual* casing of the
    host (e.g. ``forbid_uppercase_host``) because ``urlsplit`` lowercases
    the hostname for normalisation. Returns the substring between
    ``://`` and the next ``/``, ``?``, ``#``, ``@``, or end-of-string,
    with userinfo stripped. For single-colon schemes (``javascript:``,
    ``data:``) there is no host; returns an empty string in that case.
    """
    if not isinstance(url, str) or "://" not in url:
        return ""
    after = url.split("://", 1)[1]
    if "@" in after:
        after = after.split("@", 1)[1]
    for delim in ("/", "?", "#"):
        idx = after.find(delim)
        if idx >= 0:
            after = after[:idx]
    return after


def _raw_port_has_leading_zero(url: str) -> bool:
    """Detect leading-zero port encoding in the raw URL.

    ``urlsplit`` normalises ``:00080`` to ``80`` so the parsed port
    always looks benign. To catch the bypass we examine the raw URL and
    check whether the substring after the host and before either the
    ``/`` or end-of-string begins with ``:0`` followed by more digits.
    """
    if not isinstance(url, str) or "://" not in url:
        return False
    after = url.split("://", 1)[1]
    if "@" in after:
        after = after.split("@", 1)[1]
    # Strip path / query / fragment so we examine the host[:port] only.
    for delim in ("/", "?", "#"):
        idx = after.find(delim)
        if idx >= 0:
            after = after[:idx]
    # IPv6 bracket check: ports after ``]``.
    if after.startswith("["):
        close = after.find("]")
        if close < 0:
            return False
        after = after[close + 1:]
    # Look for ``:`` followed by a port that starts with 0 and has more
    # than one digit.
    if ":" not in after:
        return False
    port_str = after.rsplit(":", 1)[-1]
    return len(port_str) > 1 and port_str[0] == "0" and port_str.isdigit()


def check(url: str, rules: Allowlist | None = None) -> Finding:
    """Check a single URL against an optional allowlist.

    Returns a ``Finding`` with the worst severity observed. The parser
    differential is the baseline; the allowlist is layered on top.
    """
    rules = rules or Allowlist()

    finding = Finding(url=url)

    # Empty / None URL guard.
    if url is None:
        finding.severity = Severity.CRITICAL
        finding.notes.append("url is None")
        return finding
    if not isinstance(url, str):
        finding.severity = Severity.CRITICAL
        finding.notes.append(f"url is not a string: {type(url).__name__}")
        return finding
    if not url:
        finding.severity = Severity.CRITICAL
        finding.notes.append("url is empty")
        return finding

    # Control character / null byte / backslash string-level checks.
    if _has_control_chars(url):
        finding.rule_violations.append("forbid_control_chars")
        finding.notes.append("url contains ASCII control characters")
    if _has_null_byte(url):
        finding.rule_violations.append("forbid_null_bytes")
        finding.notes.append("url contains NULL byte")
    if _has_backslash(url):
        finding.rule_violations.append("forbid_backslash")
        finding.notes.append("url contains backslash")

    # Now parse with urlsplit; this is the canonical component extractor.
    try:
        parts = urlsplit(url)
    except (ValueError, TypeError) as exc:
        finding.severity = Severity.CRITICAL
        finding.notes.append(f"urlsplit parse error: {exc}")
        return finding

    finding.scheme = parts.scheme.lower() if parts.scheme else None
    try:
        finding.host = _host_fingerprint(parts.hostname)
        finding.port = parts.port
        finding.userinfo = parts.username or None
    except (ValueError, TypeError) as exc:
        finding.severity = Severity.CRITICAL
        finding.notes.append(f"port parse error: {exc}")
        return finding

    # The parser-differential overlay.
    diff = differential(url)
    finding.parser_anomalies = [
        f for f in diff.findings if f.get("field") in {"hostname", "scheme", "port", "path", "userinfo", "human_host"}
    ]

    # Rule checks. Violation strings are bare names (the offending value
    # is already captured on the Finding as a separate field — scheme,
    # host, port — so callers can grep on the constant name).
    if finding.scheme and rules.schemes and finding.scheme not in rules.schemes:
        finding.rule_violations.append("scheme_not_in_allowlist")

    if rules.forbid_userinfo and finding.userinfo:
        finding.rule_violations.append("forbid_userinfo")

    if finding.host:
        if rules.forbid_ip_literals:
            ip_kind = _classify_ip_literal(finding.host)
            if ip_kind:
                finding.ip_literal_kind = ip_kind
                finding.rule_violations.append("forbid_ip_literals")
        if not rules.host_matches(finding.host):
            finding.rule_violations.append("host_not_in_allowlist")
        if rules.forbid_uppercase_host:
            # urlsplit lowercases hostname, so we cannot use parts.hostname
            # to detect uppercase in the original URL. Re-extract the host
            # portion from the raw URL between "://" and the next /, ?, #, or @.
            raw_host = _raw_host_from_url(url)
            if raw_host and any(c.isupper() for c in raw_host):
                finding.rule_violations.append("forbid_uppercase_host")

    if finding.port is not None:
        if rules.ports and finding.port not in rules.ports:
            finding.rule_violations.append("port_not_in_allowlist")
        if rules.forbid_non_default_ports and finding.scheme:
            default = DEFAULT_PORTS.get(finding.scheme)
            if default is not None and finding.port != default:
                finding.rule_violations.append("non_default_port")
        # Detect leading-zero port encoding — urlsplit normalises it away
        # so we must inspect the raw URL between "://" and the next /.
        if _raw_port_has_leading_zero(url):
            finding.rule_violations.append("leading_zero_port")
            # Trigger at least a medium severity.

    # Severity: parser-differential is the baseline; rule violations push
    # it up. Null bytes / control chars are always critical.
    severities: list[str] = [diff.severity]

    # If any rule violated, escalate. Set lookups on the bare violation
    # names — the value is on the Finding dataclass already.
    RULES_AT_SEVERITY: dict[str, str] = {
        "forbid_ip_literals":      Severity.HIGH,
        "forbid_userinfo":         Severity.CRITICAL,
        "forbid_null_bytes":       Severity.CRITICAL,
        "forbid_control_chars":    Severity.CRITICAL,
        "forbid_backslash":        Severity.CRITICAL,
        "forbid_uppercase_host":   Severity.MEDIUM,
        "scheme_not_in_allowlist": Severity.HIGH,
        "host_not_in_allowlist":   Severity.HIGH,
        "port_not_in_allowlist":   Severity.MEDIUM,
        "non_default_port":        Severity.MEDIUM,
        "leading_zero_port":       Severity.MEDIUM,
    }
    if finding.rule_violations:
        for v in finding.rule_violations:
            if v in RULES_AT_SEVERITY:
                severities.append(RULES_AT_SEVERITY[v])

    finding.severity = max_severity(*severities)

    # Recommendation: a single actionable string for the CLI.
    if severity_at_least(finding.severity, Severity.CRITICAL):
        finding.recommendation = "reject"
    elif severity_at_least(finding.severity, Severity.HIGH):
        finding.recommendation = "review"
    elif severity_at_least(finding.severity, Severity.MEDIUM):
        finding.recommendation = "log"
    else:
        finding.recommendation = "allow"

    return finding


def scan(urls: Iterable[str], rules: Allowlist | None = None) -> list[Finding]:
    """Check a batch of URLs against an allowlist.

    Continues past individual parse errors. Returns a flat list of
    ``Finding`` in input order.
    """
    rules = rules or Allowlist()
    results: list[Finding] = []
    for url in urls:
        try:
            results.append(check(url, rules))
        except Exception as exc:  # noqa: BLE001 — never let one URL kill the batch
            f = Finding(url=url, severity=Severity.CRITICAL)
            f.notes.append(f"check raised: {exc!r}")
            results.append(f)
    return results


def scan_file(path: str, rules: Allowlist | None = None) -> list[Finding]:
    """Scan a file of one URL per line. ``-`` means stdin."""
    if path == "-":
        from sys import stdin as _stdin

        lines = _stdin.read().splitlines()
    else:
        with open(path, "r", encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    return scan(lines, rules)


def is_blocked(finding: Finding, threshold: str) -> bool:
    """True if the finding's severity is at or above ``threshold``."""
    return severity_at_least(finding.severity, threshold)


def blocked_findings(findings: Sequence[Finding], threshold: str) -> list[Finding]:
    """Subset of ``findings`` whose severity is at or above ``threshold``."""
    return [f for f in findings if is_blocked(f, threshold)]
