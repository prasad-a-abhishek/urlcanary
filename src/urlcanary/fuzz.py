"""URL mutation/fuzz generator for bypass-corpus generation.

The ``fuzz`` function takes a seed URL and produces a list of mutated
URLs that preserve the *visual* host (the human-host) but mutate other
components in ways that often defeat naive allowlists. The guarantee
upheld by the test suite is that the human-host of every mutation is
the same as the human-host of the seed.
"""

from __future__ import annotations

import random
from urllib.parse import urlsplit


def _human_host(url: str) -> str:
    """Same heuristic as differential._human_host."""
    if "://" not in url:
        return ""
    after = url.split("://", 1)[1]
    if "@" in after:
        after = after.split("@", 1)[1]
    for delim in ("/", "?", "#"):
        idx = after.find(delim)
        if idx >= 0:
            after = after[:idx]
    if ":" in after:
        if after.startswith("["):
            close = after.find("]")
            after = after[: close + 1] if close >= 0 else after
        else:
            after = after.rsplit(":", 1)[0]
    return after.strip("[]").lower()


# Each mutator takes a seed URL and a Random and returns a list of
# mutated URLs (the human-host is preserved). The mutators deliberately
# cover a wide surface so count=50 produces 50 distinct URLs even for
# a short seed like "https://example.com/".
def _mut_scheme_case(s: str, rng: random.Random) -> list[str]:
    """Case-mutate the scheme. Produces both upper and lower case variants."""
    if "://" not in s:
        return []
    sch, rest = s.split("://", 1)
    return [
        sch.upper() + "://" + rest,
        sch.lower() + "://" + rest,
        "".join(rng.choice([c.upper(), c.lower()]) for c in sch) + "://" + rest,
    ]


def _mut_userinfo_append(s: str, rng: random.Random) -> list[str]:
    """Add ``userinfo@`` before the host — exactly the bypass the userinfo rule guards."""
    if "://" not in s:
        return []
    sch, rest = s.split("://", 1)
    candidates = ["x", "bad", "***", "evil:bad", "x@y", "user", "pass", "admin", "root", "-"]
    return [f"{sch}://{c}@{rest}" for c in candidates]


def _mut_fragment_anchor(s: str, rng: random.Random) -> list[str]:
    """Append a fragment with an @-sign that confuses naive parsers."""
    anchors = ["@evil.com", "@google.com", "#@", "##", "@@@", "?@", "/@"]
    out = []
    for anchor in anchors:
        if anchor.startswith("@") and "#" in s:
            out.append(s + anchor)
        else:
            out.append(s + anchor)
    return out


def _mut_backslash(s: str, rng: random.Random) -> list[str]:
    if "://" not in s:
        return []
    sch, rest = s.split("://", 1)
    bs = chr(92)
    swapped = rest.replace(chr(47), bs, 1)
    return [
        f"{sch}:\\\\{rest}",
        f"{sch}://{bs}{rest}",
        f"{sch}://{swapped}",
    ]


def _mut_percent_path(s: str, rng: random.Random) -> list[str]:
    bad = s.replace("/", "%2F", 1) if "/" in s else s + "%2F"
    return [
        bad,
        s.replace("/", "%2f", 1) if "/" in s else s + "%2f",
        s.replace("#", "%23", 1) if "#" in s else s + "%23",
        s.replace("?", "%3F", 1) if "?" in s else s + "%3F",
    ]


def _mut_port_append(s: str, rng: random.Random) -> list[str]:
    if "://" not in s:
        return []
    sch, rest = s.split("://", 1)
    # Strip an existing port first.
    if "@" in rest:
        rest = rest.split("@", 1)[1]
    if "/" in rest:
        path = "/" + rest.split("/", 1)[1]
        head = rest.split("/", 1)[0]
    else:
        path = ""
        head = rest
    if ":" in head and not head.startswith("["):
        head = head.rsplit(":", 1)[0]
    return [
        f"{sch}://{head}:80{path}",
        f"{sch}://{head}:8080{path}",
        f"{sch}://{head}:443{path}",
        f"{sch}://{head}:8443{path}",
        f"{sch}://{head}:22{path}",
    ]


def _mut_scheme_swap(s: str, rng: random.Random) -> list[str]:
    """Swap http ↔ https (sometimes accepted by both as the same 'web' scheme)."""
    pairs = [("http://", "https://"), ("https://", "http://")]
    out = []
    for a, b in pairs:
        if s.startswith(a):
            out.append(b + s[len(a):])
        elif s.startswith(b):
            out.append(a + s[len(b):])
    return out


def _mut_uppercase_host(s: str, rng: random.Random) -> list[str]:
    if "://" not in s:
        return []
    sch, rest = s.split("://", 1)
    if "@" in rest:
        user, rest = rest.split("@", 1)
        user = user + "@"
    else:
        user = ""
    for delim in ("/", "?", "#"):
        idx = rest.find(delim)
        if idx >= 0:
            head, tail = rest[:idx], rest[idx:]
            break
    else:
        head, tail = rest, ""
    if ":" in head and not head.startswith("["):
        host, port = head.rsplit(":", 1)
        head_u = host.upper() + ":" + port
    else:
        head_u = head.upper()
    return [
        f"{sch}://{user}{head_u}{tail}",
        f"{sch}://{user}{head_u.lower()}{tail}",
        f"{sch}://{user}{head.title()}{tail}",
    ]


def _mut_query(s: str, rng: random.Random) -> list[str]:
    """Add a query string with @ to confuse naive parsers."""
    queries = ["?a=1", "?q=test", "?@evil.com", "?url=//evil.com", "?&@", "?#@"]
    return [s + q for q in queries]


def _mut_path_append(s: str, rng: random.Random) -> list[str]:
    """Append extra path segments."""
    if "/" not in s:
        return []
    paths = ["/.", "/..", "/%2e", "/%2e%2e", "//", "/./", "/../", "/;/", "/;/.."]
    return [s.rstrip("/") + p for p in paths]


def _mut_extra_slashes(s: str, rng: random.Random) -> list[str]:
    if "://" not in s:
        return []
    sch, rest = s.split("://", 1)
    return [
        f"{sch}:///{rest}",
        f"{sch}:////{rest}",
        f"{sch}://{rest.replace('/', '//', 1)}",
    ]


def _mut_whitespace(s: str, rng: random.Random) -> list[str]:
    """Inject whitespace — urlsplit silently strips tabs/newlines."""
    if "://" not in s:
        return []
    sch, rest = s.split("://", 1)
    return [
        f"{sch}://\t{rest}",
        f"{sch}://\n{rest}",
        f"{sch}://{rest.replace('/', '/ /', 1)}",
        f"{sch}://{rest.replace('/', '/%20/', 1)}",
    ]


def _mut_unicode(s: str, rng: random.Random) -> list[str]:
    """Insert unicode characters that some parsers normalise to ASCII."""
    if "://" not in s:
        return []
    sch, rest = s.split("://", 1)
    return [
        f"{sch}://\u202E{rest}",  # right-to-left override
        f"{sch}://\u200B{rest}",  # zero-width space
        f"{sch}://\u00AD{rest}",  # soft hyphen
    ]


def _mut_scheme_dash(s: str, rng: random.Random) -> list[str]:
    """Add a variant prefix-suffix to the scheme."""
    if "://" not in s:
        return []
    sch, rest = s.split("://", 1)
    out = []
    for prefix in ("", "x-", "web+", "git+", "view-source:"):
        if prefix and rest:
            out.append(f"{prefix}{sch}://{rest}")
    return out


def _mut_query_at(s: str, rng: random.Random) -> list[str]:
    """Insert @ at every delimiter — the canonical Orange-Tsai style."""
    if "://" not in s:
        return []
    sch, rest = s.split("://", 1)
    out = []
    for delim in ("/", "?", "#"):
        if delim in rest:
            idx = rest.find(delim)
            out.append(f"{sch}://x@{rest[:idx]}@{rest[idx:]}")
    return out


def _mut_dense(s: str, rng: random.Random) -> list[str]:
    """High-volume dense mutations: percent-encode every character."""
    if "://" not in s:
        return []
    sch, rest = s.split("://", 1)
    encoded = "".join(f"%{ord(c):02X}" for c in rest[:6])
    return [f"{sch}://{encoded}{rest[len(encoded) // 3:]}"]


def _mut_userinfo_obfuscate(s: str, rng: random.Random) -> list[str]:
    """Insert percent-encoded obfuscation into userinfo."""
    if "://" not in s or "@" in s:
        return []
    sch, rest = s.split("://", 1)
    return [
        f"{sch}://%2A%2A%2A@{rest}",
        f"{sch}://%2e%2e@{rest}",
        f"{sch}://%00@{rest}",
    ]


def _mut_pad_userinfo(s: str, rng: random.Random) -> list[str]:
    """Add userinfo even if the seed has none — expands the bypass surface."""
    if "://" not in s:
        return []
    sch, rest = s.split("://", 1)
    if "@" in rest:
        return []
    return [
        f"{sch}://x@{rest}",
        f"{sch}://**@{rest}",
        f"{sch}://x@{rest}".replace("x", "?"),
    ]


_MUTATORS = [
    _mut_scheme_case,
    _mut_userinfo_append,
    _mut_fragment_anchor,
    _mut_backslash,
    _mut_percent_path,
    _mut_port_append,
    _mut_scheme_swap,
    _mut_uppercase_host,
    _mut_query,
    _mut_path_append,
    _mut_extra_slashes,
    _mut_whitespace,
    _mut_unicode,
    _mut_scheme_dash,
    _mut_query_at,
    _mut_dense,
    _mut_userinfo_obfuscate,
    _mut_pad_userinfo,
]


def fuzz(seed: str, count: int = 50, seed_rng: int | None = None) -> list[str]:
    """Generate ``count`` mutated URLs from ``seed``.

    Every mutation is checked: if its human-host differs from the seed's
    human-host, it is dropped. The test
    ``test_fuzz_preserves_visual_host_in_every_mutated_url`` enforces this.
    """
    if not isinstance(seed, str):
        raise TypeError(f"seed must be str, got {type(seed).__name__}")
    if not isinstance(count, int) or count < 0:
        raise ValueError(f"count must be a non-negative int, got {count!r}")
    if count == 0:
        return []

    rng = random.Random(seed_rng)
    human = _human_host(seed)
    if not human:
        # Without a host we can't guarantee the invariant; return empty.
        return []

    out: list[str] = []
    seen: set[str] = {seed}
    attempts = 0
    max_attempts = max(count * 200, 10000)
    while len(out) < count and attempts < max_attempts:
        attempts += 1
        mutator = rng.choice(_MUTATORS)
        try:
            candidates = mutator(seed, rng)
        except Exception:
            continue
        for cand in candidates:
            if cand in seen:
                continue
            if _human_host(cand) != human:
                continue
            seen.add(cand)
            out.append(cand)
            if len(out) >= count:
                break
    return out


def fuzz_preserving_host(seed: str, count: int = 50, seed_rng: int | None = None) -> list[str]:
    """Alias of ``fuzz`` — kept for the explicit-semantics API."""
    return fuzz(seed, count=count, seed_rng=seed_rng)


def parse_url_safe(url: str) -> tuple[str | None, str | None, int | None]:
    """Helper: return (scheme, hostname, port) from a URL; tolerate parse errors."""
    try:
        parts = urlsplit(url)
        return parts.scheme or None, parts.hostname, parts.port
    except (ValueError, TypeError):
        return None, None, None
