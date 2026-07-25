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


DEFAULT_PORTS: dict[str, int] = {
    "http": 80, "https": 443, "ws": 80, "wss": 443,
    "ftp": 21, "ssh": 22, "gopher": 70, "ldap": 389,
}


def _classify_ip_literal(host: str | None) -> str | None:
    """Return "ipv4", "ipv6" or None for a host string.

    Also catches obfuscated integer / hex / octal IPv4 forms that
    ``urlsplit`` does not de-obfuscate (``0x7f000001``, ``0177.0.0.1``,
    ``2130706433``, etc.) so the ``forbid_ip_literals`` rule fires before
    a downstream user-agent sends them to the kernel where some accept
    one form and not another.
    """
    if not host:
        return None
    lower = host.lower().rstrip(".")
    if lower == "localhost" or lower.endswith((".localhost", ".localdomain")):
        return "ipv4"
    if ":" in host:
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            return None
        return "ipv6" if isinstance(addr, ipaddress.IPv6Address) else None
    try:
        addr = ipaddress.ip_address(host)
        if isinstance(addr, ipaddress.IPv4Address):
            return "ipv4"
    except ValueError:
        pass
    if host.startswith(("0x", "0X")) or any(s.startswith("0x") for s in host.lower().split(".")):
        return "ipv4"
    # Legacy IPv4 text (inet_aton semantics: 1-4 numeric components).
    parts = host.split(".")
    if 1 <= len(parts) <= 4 and all(parts):
        try:
            values = [int(p, 16) if p.lower().startswith("0x")
                      else int(p, 8) if len(p) > 1 and p.startswith("0")
                      else int(p, 10) for p in parts]
        except ValueError:
            values = []
        if values:
            limits = {1: (0xFFFFFFFF,), 2: (0xFF, 0xFFFFFF),
                      3: (0xFF, 0xFF, 0xFFFF), 4: (0xFF, 0xFF, 0xFF, 0xFF)}[len(values)]
            if all(0 <= v <= lim for v, lim in zip(values, limits)):
                return "ipv4"
    return None


def _has_control_chars(s: str) -> bool:
    return any(ord(c) < 0x20 or ord(c) == 0x7F for c in s)


def _has_backslash(s: str) -> bool:
    return "\\" in s


def _has_null_byte(s: str) -> bool:
    return "\x00" in s


def _raw_host(url: str) -> str:
    """Extract host portion of ``url`` exactly as written.

    Needed when a rule cares about *visual* casing (``forbid_uppercase_host``)
    because ``urlsplit`` lowercases hostname. Returns the substring between
    ``://`` and the next ``/``, ``?``, ``#``, ``@``, or end-of-string, with
    userinfo stripped. Single-colon schemes (``javascript:``, ``data:``)
    return "" since there is no host.
    """
    if not isinstance(url, str) or "://" not in url:
        return ""
    after = url.split("://", 1)[1]
    if "@" in after:
        after = after.split("@", 1)[1]
    for d in ("/", "?", "#"):
        i = after.find(d)
        if i >= 0:
            after = after[:i]
    return after


# Back-compat aliases used by tests.
_raw_host_from_url = _raw_host
_host_fingerprint = lambda h: h.lower() if h else None  # noqa: E731


def _raw_port_has_leading_zero(url: str) -> bool:
    """Detect leading-zero port encoding in the raw URL.

    ``urlsplit`` normalises ``:00080`` to ``80`` so the parsed port always
    looks benign. We examine the raw URL to catch the bypass.
    """
    if not isinstance(url, str) or "://" not in url:
        return False
    after = url.split("://", 1)[1]
    if "@" in after:
        after = after.split("@", 1)[1]
    for d in ("/", "?", "#"):
        i = after.find(d)
        if i >= 0:
            after = after[:i]
    if after.startswith("["):
        close = after.find("]")
        if close < 0:
            return False
        after = after[close + 1:]
    if ":" not in after:
        return False
    port_str = after.rsplit(":", 1)[-1]
    return len(port_str) > 1 and port_str[0] == "0" and port_str.isdigit()


# Rule-name → severity mapping. Escalates severity from rule violations.
_RULES_AT_SEVERITY: dict[str, str] = {
    "forbid_ip_literals": Severity.HIGH,
    "forbid_userinfo": Severity.CRITICAL,
    "forbid_null_bytes": Severity.CRITICAL,
    "forbid_control_chars": Severity.CRITICAL,
    "forbid_backslash": Severity.CRITICAL,
    "forbid_uppercase_host": Severity.MEDIUM,
    "scheme_not_in_allowlist": Severity.HIGH,
    "host_not_in_allowlist": Severity.HIGH,
    "port_not_in_allowlist": Severity.MEDIUM,
    "non_default_port": Severity.MEDIUM,
    "leading_zero_port": Severity.MEDIUM,
}


def check(url: str, rules: Allowlist | None = None) -> Finding:
    """Check a single URL against an optional allowlist.

    Returns a ``Finding`` with the worst severity observed. The parser
    differential is the baseline; the allowlist is layered on top.
    """
    rules = rules or Allowlist()
    finding = Finding(url=url)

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

    if _has_control_chars(url):
        finding.rule_violations.append("forbid_control_chars")
        finding.notes.append("url contains ASCII control characters")
    if _has_null_byte(url):
        finding.rule_violations.append("forbid_null_bytes")
        finding.notes.append("url contains NULL byte")
    if _has_backslash(url):
        finding.rule_violations.append("forbid_backslash")
        finding.notes.append("url contains backslash")

    try:
        parts = urlsplit(url)
    except (ValueError, TypeError) as exc:
        finding.severity = Severity.CRITICAL
        finding.notes.append(f"urlsplit parse error: {exc}")
        return finding

    finding.scheme = parts.scheme.lower() if parts.scheme else None
    try:
        finding.host = parts.hostname.lower() if parts.hostname else None
        finding.port = parts.port
        finding.userinfo = parts.username or None
    except (ValueError, TypeError) as exc:
        finding.severity = Severity.CRITICAL
        finding.notes.append(f"port parse error: {exc}")
        return finding

    diff = differential(url)
    finding.parser_anomalies = [
        f for f in diff.findings
        if f.get("field") in {"hostname", "scheme", "port", "path", "userinfo", "human_host"}
    ]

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
            raw_host = _raw_host(url)
            if raw_host and any(c.isupper() for c in raw_host):
                finding.rule_violations.append("forbid_uppercase_host")

    if finding.port is not None:
        if rules.ports and finding.port not in rules.ports:
            finding.rule_violations.append("port_not_in_allowlist")
        if rules.forbid_non_default_ports and finding.scheme:
            default = DEFAULT_PORTS.get(finding.scheme)
            if default is not None and finding.port != default:
                finding.rule_violations.append("non_default_port")
        if _raw_port_has_leading_zero(url):
            finding.rule_violations.append("leading_zero_port")

    severities: list[str] = [diff.severity]
    if finding.rule_violations:
        severities.extend(sev for v in finding.rule_violations
                          if (sev := _RULES_AT_SEVERITY.get(v)) is not None)
    finding.severity = max_severity(*severities)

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