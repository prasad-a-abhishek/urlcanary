"""Finding dataclass and severity enum shared across the package."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


# Severity ordering: ok < low < medium < high < critical.
# We use a tuple of strings so they're JSON-serialisable as-is.
SEVERITIES: tuple[str, ...] = ("ok", "low", "medium", "high", "critical")
SEVERITY_RANK: dict[str, int] = {s: i for i, s in enumerate(SEVERITIES)}


class Severity:
    """String constants for the five severity levels.

    Use these instead of raw strings so a typo is a NameError.
    """

    OK = "ok"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


def severity_at_least(actual: str, threshold: str) -> bool:
    """Return True if ``actual`` is at or above ``threshold`` on the ladder."""
    return SEVERITY_RANK[actual] >= SEVERITY_RANK[threshold]


def max_severity(*levels: str) -> str:
    """Return the highest severity among the inputs; "ok" if nothing given."""
    if not levels:
        return Severity.OK
    return max(levels, key=lambda s: SEVERITY_RANK[s])


@dataclass
class Finding:
    """The result of running ``check`` on a single URL."""

    url: str
    severity: str = Severity.OK
    scheme: str | None = None
    host: str | None = None
    port: int | None = None
    userinfo: str | None = None
    rule_violations: list[str] = field(default_factory=list)
    parser_anomalies: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    ip_literal_kind: str | None = None  # "ipv4" | "ipv6" | None
    recommendation: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly dict representation."""
        return {
            "url": self.url,
            "verdict": self.severity,
            "scheme": self.scheme,
            "host": self.host,
            "port": self.port,
            "userinfo": self.userinfo,
            "rule_violations": self.rule_violations,
            "parser_anomalies": self.parser_anomalies,
            "notes": self.notes,
            "ip_literal_kind": self.ip_literal_kind,
            "recommendation": self.recommendation,
        }
