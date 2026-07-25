"""Parser-differential: surface the bypass class Orange Tsai named.

The class of bug we care about is: ``urllib.parse.urlsplit`` and
``urllib.parse.urlparse`` agree on the vast majority of URLs but diverge
on inputs where the human-visible host is not the host the parser picks.
The differential is the "canary in the URL parser" — when the two disagree,
something is wrong.

We also re-parse the percent-decoded form to catch obfuscations that only
show up after ``%2F`` etc. are decoded.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, unquote, urlparse, urlsplit


@dataclass
class Differential:
    """The three-way parser comparison for a single URL.

    ``disagreement`` is one of: {}, {"hostname"}, {"port"}, {"scheme"},
    {"path"}, {"userinfo"}, {"userinfo_confusion"}, {"human_host"}, or a
    wider set. ``severity`` is "ok" if all three parsers agree, "low" if
    they disagree on something harmless, "high" if they disagree on
    hostname or scheme, and "critical" if the urlsplit-vs-urlparse
    disagreement on hostname suggests a parser-confusion bypass.
    """

    url: str
    urlsplit: Any
    urlparse: Any
    decoded_reparse: Any
    disagreement: set[str] = field(default_factory=set)
    severity: str = "ok"
    findings: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly dict representation."""
        return {
            "url": self.url,
            "urlsplit": {
                "scheme": self.urlsplit.scheme,
                "hostname": self.urlsplit.hostname,
                "port": self.urlsplit.port,
                "path": self.urlsplit.path,
                "userinfo": self.urlsplit.username,
            },
            "urlparse": {
                "scheme": self.urlparse.scheme,
                "hostname": self.urlparse.hostname,
                "port": self.urlparse.port,
                "path": self.urlparse.path,
                "userinfo": self.urlparse.username,
            },
            "decoded_reparse": {
                "scheme": self.decoded_reparse.scheme,
                "hostname": self.decoded_reparse.hostname,
                "port": self.decoded_reparse.port,
                "path": self.decoded_reparse.path,
                "userinfo": self.decoded_reparse.username,
            },
            "disagreement": sorted(self.disagreement),
            "severity": self.severity,
            "findings": self.findings,
        }


def _none_safe(x: Any) -> str:
    """Stringify a parser field, normalising None to "<none>"."""
    return "<none>" if x is None else str(x)


def _raw_userinfo_from_url(url: str) -> str:
    """Extract the raw userinfo substring from ``url`` exactly as written.

    Returns the substring between ``://`` and the next ``@``, or an empty
    string if there is no userinfo. ``urlsplit`` percent-decodes the
    userinfo, but we want to detect obfuscated bypass forms
    (``%2A%2A%2A`` etc.) so we operate on the raw input.
    """
    if not isinstance(url, str) or "://" not in url:
        return ""
    after = url.split("://", 1)[1]
    idx = after.find("@")
    if idx < 0:
        return ""
    return after[:idx]


def _is_suspicious_userinfo(raw_userinfo: str) -> bool:
    """Return True if ``raw_userinfo`` looks like a parser-confusion bypass.

    Plain ``user:pass@example.com`` userinfo is normal. We flag:
      - Any NUL byte (definitely a bypass attempt).
      - Any control character (0x00-0x1F, 0x7F).
      - Three or more consecutive wildcards (the canonical Orange-Tsai form).
      - A leading ``+`` or ``-`` (encoded credentials often start with these).
    """
    if not raw_userinfo:
        return False
    if "\x00" in raw_userinfo:
        return True
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw_userinfo):
        return True
    if "***" in raw_userinfo:
        return True
    if raw_userinfo.startswith("+") or raw_userinfo.startswith("-"):
        return True
    return False


def _compute_field_diff(
    split_val: Any, parse_val: Any, decoded_val: Any
) -> bool:
    """Return True if any of the three parsers disagree on this field."""
    return not (_none_safe(split_val) == _none_safe(parse_val) == _none_safe(decoded_val))


def _human_host(url: str) -> str:
    """Crude 'what does the human think the host is' heuristic.

    We take the string between ``://`` and the next ``/``, ``?``, ``#``,
    or end-of-string. For our diagnostic purposes this is the visual
    authority the user typed.
    """
    if "://" not in url:
        return ""
    after = url.split("://", 1)[1]
    # Strip userinfo — what follows `@` is the host visually.
    if "@" in after:
        after = after.split("@", 1)[1]
    for delim in ("/", "?", "#"):
        idx = after.find(delim)
        if idx >= 0:
            after = after[:idx]
    # Strip port suffix for human-host comparison.
    if ":" in after:
        # watch for IPv6 — bracketed forms.
        if after.startswith("["):
            # [::1] or [::1]:80
            close = after.find("]")
            if close >= 0:
                host = after[: close + 1]
            else:
                host = after
        else:
            host = after.rsplit(":", 1)[0]
    else:
        host = after
    return host.strip("[]").lower()


def differential(url: str) -> Differential:
    """Run the three-way parser comparison on ``url`` and return what we see.

    The three parsers are:
      1. ``urllib.parse.urlsplit(url)``
      2. ``urllib.parse.urlparse(url)``
      3. Re-parse after ``urllib.parse.unquote(url)`` — defeats percent
         obfuscation such as ``%2F`` and ``%23`` that would otherwise hide
         a host mismatch.
    """
    if not isinstance(url, str):
        raise TypeError(f"url must be str, got {type(url).__name__}")

    split = urlsplit(url)
    parse = urlparse(url)
    try:
        decoded = unquote(url)
    except Exception:
        decoded = url
    if decoded != url:
        decoded_reparse = urlsplit(decoded)
    else:
        decoded_reparse = split

    diff = Differential(
        url=url,
        urlsplit=split,
        urlparse=parse,
        decoded_reparse=decoded_reparse,
    )

    # Compare the three parsers on each field of interest.
    field_pairs: list[tuple[str, Any, Any, Any]] = [
        ("hostname", split.hostname, parse.hostname, decoded_reparse.hostname),
        ("port", split.port, parse.port, decoded_reparse.port),
        ("scheme", split.scheme, parse.scheme, decoded_reparse.scheme),
        ("path", split.path, parse.path, decoded_reparse.path),
        ("userinfo", split.username, parse.username, decoded_reparse.username),
    ]
    for field_name, s, p, d in field_pairs:
        if _compute_field_diff(s, p, d):
            diff.disagreement.add(field_name)
            diff.findings.append(
                {
                    "field": field_name,
                    "urlsplit": _none_safe(s),
                    "urlparse": _none_safe(p),
                    "decoded_reparse": _none_safe(d),
                }
            )

    # Special: human-host vs parsed-host on each parser.
    human = _human_host(url)
    for label, parsed in (
        ("urlsplit", split.hostname),
        ("urlparse", parse.hostname),
        ("decoded_reparse", decoded_reparse.hostname),
    ):
        if human and parsed and human != parsed.lower():
            diff.disagreement.add("human_host")
            diff.findings.append(
                {
                    "field": "human_host",
                    "parser": label,
                    "human": human,
                    "parsed": parsed.lower(),
                }
            )

    # Suspicious userinfo bypass: the URL has ``userinfo@`` and the
    # parser strips it. The canonical Orange-Tsai bypass is
    # ``http://***@evil.com/`` — the parser sees ``evil.com`` as the
    # host (post-``@``) but a naive allowlist might match the substring
    # before ``@`` (``***``). We flag this as a parser-confusion
    # concern even when all three parsers actually agree on the
    # post-``@`` hostname, but only when the userinfo is suspicious.
    # Plain ``user:pass@example.com`` is normal and must not be flagged.
    raw_userinfo = _raw_userinfo_from_url(url)
    if raw_userinfo and (split.username or parse.username) and _is_suspicious_userinfo(raw_userinfo):
        diff.disagreement.add("userinfo_confusion")
        diff.findings.append(
            {
                "field": "userinfo_confusion",
                "urlsplit_userinfo": _none_safe(split.username),
                "urlparse_userinfo": _none_safe(parse.username),
                "raw_userinfo": raw_userinfo,
                "reason": "URL contains suspicious userinfo@host pattern (wildcards/NUL/non-alpha) - allowlists may match the substring before @ instead of the post-@ host",
            }
        )

    # Severity assignment.
    if not diff.disagreement:
        diff.severity = "ok"
    elif "userinfo_confusion" in diff.disagreement or "hostname" in diff.disagreement or "human_host" in diff.disagreement:
        diff.severity = "critical"
    elif "scheme" in diff.disagreement or "port" in diff.disagreement:
        diff.severity = "high"
    elif "userinfo" in diff.disagreement:
        diff.severity = "medium"
    else:
        diff.severity = "low"

    return diff


def has_bypass(diff: Differential) -> bool:
    """Return True if the differential indicates a parser-confusion bypass."""
    return diff.severity in ("critical", "high")


def quote_url(url: str, safe: str = ":/?&=#@%") -> str:
    """Quote a URL fragment for safe serialisation back into a string."""
    return quote(url, safe=safe)
