"""urlcanary — URL parser-differential + allowlist gate.

A small, stdlib-only Python library that flags SSRF and parser-confusion
bypasses in URLs by combining:
  1. A strict allowlist (scheme / host / port / userinfo / path / IP literals)
  2. A parser-differential between ``urllib.parse.urlsplit`` and
     ``urllib.parse.urlparse`` (and a third pass on the percent-decoded form)
     to surface the exact bypass class Orange Tsai named in his 2017 paper.

Public API:
  - ``check(url, rules=...)``        → ``list[Finding]``
  - ``differential(url)``            → ``Differential``
  - ``scan(urls, rules=...)``        → ``list[Finding]`` (flat, in input order)
  - ``fuzz(seed, count=...)``        → ``list[str]``
  - ``Allowlist``, ``Finding``, ``Differential``, ``Severity``

All modules use only the Python standard library. No third-party dependencies.
"""

from __future__ import annotations

from .allowlist import Allowlist, allowlist_default, load_rules
from .differential import Differential, differential
from .finding import Finding, Severity
from .fuzz import fuzz
from .scan import check, scan

__all__ = [
    "Allowlist",
    "Differential",
    "Finding",
    "Severity",
    "allowlist_default",
    "check",
    "differential",
    "fuzz",
    "load_rules",
    "scan",
]

__version__ = "0.1.0"
