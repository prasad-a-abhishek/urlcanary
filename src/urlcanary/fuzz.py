"""URL mutation/fuzz generator for bypass-corpus generation.

``fuzz`` takes a seed URL and produces mutated URLs that preserve the
*visual* host but mutate other components in ways that often defeat
naive allowlists. The guarantee upheld by the test suite is that the
human-host of every mutation is the same as the human-host of the seed.
"""
from __future__ import annotations

import random
from urllib.parse import urlsplit


def _human_host(url: str) -> str:
    """Visual authority: between ``://`` and next ``/``, ``?``, ``#``, or end."""
    if "://" not in url:
        return ""
    after = url.split("://", 1)[1]
    if "@" in after:
        after = after.split("@", 1)[1]
    for d in ("/", "?", "#"):
        i = after.find(d)
        if i >= 0:
            after = after[:i]
    if ":" in after:
        if after.startswith("["):
            close = after.find("]")
            host = after[: close + 1] if close >= 0 else after
        else:
            host = after.rsplit(":", 1)[0]
    else:
        host = after
    return host.strip("[]").lower()


def _sch(s: str) -> list[str] | None:
    """Split into (scheme, rest); None if no scheme separator."""
    return s.split("://", 1) if "://" in s else None


def _tail(rest: str) -> tuple[str, str]:
    """Return (head_before_delim, tail_from_delim); tail="" if none."""
    for d in ("/", "?", "#"):
        i = rest.find(d)
        if i >= 0:
            return rest[:i], rest[i:]
    return rest, ""


def _ho(rest: str) -> str:
    """Bare host string (strip userinfo + path + port)."""
    if "@" in rest:
        rest = rest.split("@", 1)[1]
    head, _ = _tail(rest)
    if ":" in head and not head.startswith("["):
        head = head.rsplit(":", 1)[0]
    return head


def _pa(rest: str) -> str:
    """Path part of ``rest`` (from first ``/``)."""
    i = rest.find("/")
    return rest[i:] if i >= 0 else ""


# Each mutator returns a list of mutated URLs. The fuzz loop drops any
# whose human-host differs from the seed's.
def _mut_scheme_case(s, _rng):
    sp = _sch(s)
    if not sp:
        return []
    sch, rest = sp
    return [sch.upper() + "://" + rest, sch.lower() + "://" + rest,
            "".join(_rng.choice([c.upper(), c.lower()]) for c in sch) + "://" + rest]


def _mut_userinfo_append(s, _rng):
    sp = _sch(s)
    if not sp:
        return []
    sch, rest = sp
    return [f"{sch}://{c}@{rest}" for c in
            ("x", "bad", "***", "evil:bad", "x@y", "user", "pass", "admin", "root", "-")]


def _mut_fragment_anchor(s, _rng):
    return [s + a for a in ("@evil.com", "@google.com", "#@", "##", "@@@", "?@", "/@")]


def _mut_backslash(s, _rng):
    sp = _sch(s)
    if not sp:
        return []
    sch, rest = sp
    bs = chr(92)
    return [f"{sch}:\\\\{rest}", f"{sch}://{bs}{rest}",
            f"{sch}://{rest.replace(chr(47), bs, 1)}"]


def _mut_percent_path(s, _rng):
    b1 = s.replace("/", "%2F", 1) if "/" in s else s + "%2F"
    b2 = s.replace("/", "%2f", 1) if "/" in s else s + "%2f"
    b3 = s.replace("#", "%23", 1) if "#" in s else s + "%23"
    b4 = s.replace("?", "%3F", 1) if "?" in s else s + "%3F"
    return [b1, b2, b3, b4]


def _mut_port_append(s, _rng):
    sp = _sch(s)
    if not sp:
        return []
    sch, rest = sp
    return [f"{sch}://{_ho(rest)}:{p}{_pa(rest)}" for p in (80, 8080, 443, 8443, 22)]


def _mut_scheme_swap(s, _rng):
    out = []
    for a, b in (("http://", "https://"), ("https://", "http://")):
        if s.startswith(a):
            out.append(b + s[len(a):])
        elif s.startswith(b):
            out.append(a + s[len(b):])
    return out


def _mut_uppercase_host(s, _rng):
    sp = _sch(s)
    if not sp:
        return []
    sch, rest = sp
    user = (rest.split("@", 1)[0] + "@") if "@" in rest else ""
    if "@" in rest:
        rest = rest.split("@", 1)[1]
    head, tail = _tail(rest)
    if ":" in head and not head.startswith("["):
        host, port = head.rsplit(":", 1)
        h_u = host.upper() + ":" + port
    else:
        h_u = head.upper()
    return [f"{sch}://{user}{h_u}{tail}", f"{sch}://{user}{h_u.lower()}{tail}",
            f"{sch}://{user}{head.title()}{tail}"]


def _mut_query(s, _rng):
    return [s + q for q in ("?a=1", "?q=test", "?@evil.com", "?url=//evil.com", "?&@", "?#@")]


def _mut_path_append(s, _rng):
    if "/" not in s:
        return []
    paths = ("/.", "/..", "/%2e", "/%2e%2e", "//", "/./", "/../", "/;/", "/;/..")
    return [s.rstrip("/") + p for p in paths]


def _mut_extra_slashes(s, _rng):
    sp = _sch(s)
    if not sp:
        return []
    sch, rest = sp
    return [f"{sch}:///{rest}", f"{sch}:////{rest}",
            f"{sch}://{rest.replace('/', '//', 1)}"]


def _mut_whitespace(s, _rng):
    sp = _sch(s)
    if not sp:
        return []
    sch, rest = sp
    return [f"{sch}://\t{rest}", f"{sch}://\n{rest}",
            f"{sch}://{rest.replace('/', '/ /', 1)}",
            f"{sch}://{rest.replace('/', '/%20/', 1)}"]


def _mut_unicode(s, _rng):
    sp = _sch(s)
    if not sp:
        return []
    sch, rest = sp
    return [f"{sch}://\u202E{rest}", f"{sch}://\u200B{rest}", f"{sch}://\u00AD{rest}"]


def _mut_scheme_dash(s, _rng):
    sp = _sch(s)
    if not sp:
        return []
    sch, rest = sp
    return [f"{p}{sch}://{rest}" for p in ("x-", "web+", "git+", "view-source:")]


def _mut_query_at(s, _rng):
    sp = _sch(s)
    if not sp:
        return []
    sch, rest = sp
    out = []
    for d in ("/", "?", "#"):
        if d in rest:
            i = rest.find(d)
            out.append(f"{sch}://x@{rest[:i]}@{rest[i:]}")
    return out


def _mut_dense(s, _rng):
    sp = _sch(s)
    if not sp:
        return []
    sch, rest = sp
    enc = "".join(f"%{ord(c):02X}" for c in rest[:6])
    return [f"{sch}://{enc}{rest[len(enc) // 3:]}"]


def _mut_userinfo_obfuscate(s, _rng):
    sp = _sch(s)
    if not sp or "@" in s:
        return []
    sch, rest = sp
    return [f"{sch}://%2A%2A%2A@{rest}", f"{sch}://%2e%2e@{rest}", f"{sch}://%00@{rest}"]


def _mut_pad_userinfo(s, _rng):
    sp = _sch(s)
    if not sp or "@" in s:
        return []
    sch, rest = sp
    return [f"{sch}://x@{rest}", f"{sch}://**@{rest}", f"{sch}://?@{rest}"]


_MUTATORS = (
    _mut_scheme_case, _mut_userinfo_append, _mut_fragment_anchor,
    _mut_backslash, _mut_percent_path, _mut_port_append,
    _mut_scheme_swap, _mut_uppercase_host, _mut_query,
    _mut_path_append, _mut_extra_slashes, _mut_whitespace,
    _mut_unicode, _mut_scheme_dash, _mut_query_at, _mut_dense,
    _mut_userinfo_obfuscate, _mut_pad_userinfo,
)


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
            if cand in seen or _human_host(cand) != human:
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
    """Return (scheme, hostname, port) from a URL; tolerate parse errors."""
    try:
        p = urlsplit(url)
        return p.scheme or None, p.hostname, p.port
    except (ValueError, TypeError):
        return None, None, None