"""Allowlist rule engine and JSON rules-file loader."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Iterable


# Valid scheme tokens: ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )
_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+\-.]*$")

# Host pattern syntax: a literal (e.g. ``example.com``) or a wildcard
# subdomain pattern (e.g. ``*.example.com``). Anything else is rejected.
_HOST_LITERAL_RE = re.compile(r"^[a-zA-Z0-9.\-]+$")
_WILDCARD_RE = re.compile(r"^\*\.[a-zA-Z0-9.\-]+$")

# Allowed rule keys at the top level.
_VALID_RULE_KEYS = frozenset(
    {
        "schemes",
        "hosts",
        "ports",
        "forbid_userinfo",
        "forbid_ip_literals",
        "forbid_backslash",
        "forbid_control_chars",
        "forbid_uppercase_host",
        "forbid_null_bytes",
        "forbid_non_default_ports",
    }
)

# Allowed ports are 1..65535.
_PORT_RANGE = range(1, 65536)


@dataclass
class Allowlist:
    """A parsed allowlist of permitted URL components.

    All fields are optional; an empty Allowlist means "no rule violations
    ever" (the parser-differential is the only source of findings).

    Rules:
      - ``schemes``         set of low-cased scheme strings.
      - ``hosts``           set of host patterns: literal ``example.com``
                            or wildcard ``*.example.com``.
      - ``ports``           set of allowed integer ports.
      - ``forbid_userinfo``  reject any URL with ``userinfo@``.
      - ``forbid_ip_literals``  reject IP literal hosts (v4 or v6).
      - ``forbid_backslash``  reject ``\\`` anywhere in the URL.
      - ``forbid_control_chars``  reject ASCII control chars (0x00-0x1F, 0x7F).
      - ``forbid_uppercase_host``  reject uppercase letters in the host.
      - ``forbid_null_bytes``  reject ASCII NUL (0x00).
      - ``forbid_non_default_ports``  reject URL with a port that differs
                            from the scheme default (80 for http, 443 for https).
    """

    schemes: set[str] = field(default_factory=set)
    hosts: set[str] = field(default_factory=set)
    ports: set[int] = field(default_factory=set)
    forbid_userinfo: bool = False
    forbid_ip_literals: bool = False
    forbid_backslash: bool = False
    forbid_control_chars: bool = False
    forbid_uppercase_host: bool = False
    forbid_null_bytes: bool = False
    forbid_non_default_ports: bool = False

    def host_matches(self, host: str | None) -> bool:
        """Return True if ``host`` is permitted by the ``hosts`` pattern set.

        An empty ``hosts`` set returns True (no host rule to violate).
        Wildcard patterns: ``*.example.com`` matches any subdomain but
        not the apex itself.
        """
        if not self.hosts:
            return True
        if host is None:
            return False
        host = host.lower()
        for pattern in self.hosts:
            pat = pattern.lower()
            if pat == host:
                return True
            if pat.startswith("*."):
                suffix = pat[2:]
                if host.endswith("." + suffix) and host != suffix:
                    return True
        return False


def _validate_scheme(s: str) -> None:
    if not isinstance(s, str) or not _SCHEME_RE.match(s):
        raise ValueError(f"invalid scheme token: {s!r}")


def _validate_host(h: str) -> None:
    if not isinstance(h, str) or not (
        _HOST_LITERAL_RE.match(h) or _WILDCARD_RE.match(h)
    ):
        raise ValueError(f"invalid host pattern: {h!r}")


def _validate_port(p: int) -> None:
    if not isinstance(p, int) or p not in _PORT_RANGE:
        raise ValueError(f"invalid port: {p!r}")


def allowlist_from_dict(data: dict) -> Allowlist:
    """Construct an Allowlist from a dict, validating every field.

    Raises ``ValueError`` for any unknown key or malformed value.
    """
    if not isinstance(data, dict):
        raise ValueError("rules must be a JSON object")
    unknown = set(data.keys()) - _VALID_RULE_KEYS
    if unknown:
        raise ValueError(f"unknown rule keys: {sorted(unknown)}")

    schemes = set()
    for s in data.get("schemes", []) or []:
        _validate_scheme(s)
        schemes.add(s.lower())

    hosts = set()
    for h in data.get("hosts", []) or []:
        _validate_host(h)
        hosts.add(h)

    ports = set()
    for p in data.get("ports", []) or []:
        _validate_port(p)
        ports.add(p)

    return Allowlist(
        schemes=schemes,
        hosts=hosts,
        ports=ports,
        forbid_userinfo=bool(data.get("forbid_userinfo", False)),
        forbid_ip_literals=bool(data.get("forbid_ip_literals", False)),
        forbid_backslash=bool(data.get("forbid_backslash", False)),
        forbid_control_chars=bool(data.get("forbid_control_chars", False)),
        forbid_uppercase_host=bool(data.get("forbid_uppercase_host", False)),
        forbid_null_bytes=bool(data.get("forbid_null_bytes", False)),
        forbid_non_default_ports=bool(data.get("forbid_non_default_ports", False)),
    )


def load_rules(path_or_obj: str | dict) -> Allowlist:
    """Load rules from a JSON file path or an already-parsed dict.

    Raises ``ValueError`` (with a clear message) for malformed rules.
    Raises ``FileNotFoundError`` for missing files.
    """
    if isinstance(path_or_obj, dict):
        return allowlist_from_dict(path_or_obj)
    with open(path_or_obj, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    return allowlist_from_dict(data)


def allowlist_default() -> Allowlist:
    """A reasonable default allowlist for http/https web traffic."""
    return Allowlist(
        schemes={"http", "https"},
        hosts=set(),
        ports={80, 443},
        forbid_userinfo=True,
        forbid_ip_literals=True,
        forbid_backslash=True,
        forbid_control_chars=True,
        forbid_null_bytes=True,
        forbid_non_default_ports=True,
    )


def iter_rule_keys() -> Iterable[str]:
    """Iterate over the legal rule keys (for introspection / docs)."""
    return iter(sorted(_VALID_RULE_KEYS))
