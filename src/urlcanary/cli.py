"""urlcanary CLI — parse args, dispatch to library, format output."""

from __future__ import annotations

import argparse
import io
import json
import sys
from typing import IO, Sequence

from . import __version__
from .allowlist import Allowlist, allowlist_default, load_rules
from .finding import Finding, Severity, severity_at_least
from .fuzz import fuzz
from .scan import blocked_findings, scan, scan_file


# Exit codes (per spec):
#   0 = all clean (no findings at or above --deny-on)
#   1 = at least one finding (at or above --deny-on)
#   2 = parse error
#   3 = bad rules file / bad CLI args
EXIT_OK = 0
EXIT_FINDING = 1
EXIT_PARSE = 2
EXIT_BAD_RULES = 3


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="urlcanary",
        description=(
            "URL parser-differential + allowlist gate. Flags SSRF and "
            "parser-confusion bypasses before they reach urlopen / requests."
        ),
        # We handle help/version ourselves so main() can return cleanly
        # instead of argparse calling sys.exit() inside.
        add_help=False,
    )
    p.add_argument(
        "-h", "--help",
        action="store_true",
        help="Show this help message and exit.",
    )
    p.add_argument(
        "--version",
        action="store_true",
        help="Show the urlcanary version and exit.",
    )
    p.add_argument(
        "url_or_file",
        nargs="?",
        default=None,
        help=(
            "A URL to check, or a path to a file of one URL per line "
            "(use '-' for stdin). With --fuzz, this is the seed URL."
        ),
    )
    p.add_argument(
        "--rules",
        default=None,
        help="Path to a JSON rules file (Allowlist schema).",
    )
    p.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )
    p.add_argument(
        "--deny-on",
        choices=("low", "medium", "high", "critical"),
        default="medium",
        help="Exit-code threshold (default: medium).",
    )
    p.add_argument(
        "--exit-code",
        action="store_true",
        help="Use the standard exit codes (0/1/2/3). Default: text output only.",
    )
    p.add_argument(
        "--fuzz",
        action="store_true",
        help="Generate a bypass corpus from a seed URL (URL_OR_FILE is the seed).",
    )
    p.add_argument(
        "--count",
        type=int,
        default=50,
        help="Number of mutations to generate when --fuzz is set (default: 50).",
    )
    p.add_argument(
        "--output",
        default=None,
        help="Write output to a file instead of stdout.",
    )
    return p


def _format_text(findings: list[Finding]) -> str:
    if not findings:
        return "[ok] no findings\n"
    # If every finding is severity=ok and has no rule violations and no
    # parser anomalies, the batch is clean — emit a single "no findings"
    # line so the text output is friendly for clean inputs.
    if all(
        f.severity == "ok" and not f.rule_violations and not f.parser_anomalies
        for f in findings
    ):
        return "[ok] no findings\n"
    lines = []
    for f in findings:
        tag = f"[{f.severity.upper()}]"
        if f.rule_violations:
            tag = f"[!] {f.severity.upper()}"
        lines.append(f"{tag} {f.url}")
        for note in f.notes:
            lines.append(f"    note: {note}")
        for violation in f.rule_violations:
            lines.append(f"    rule: {violation}")
        for anom in f.parser_anomalies:
            if "urlsplit" in anom and "urlparse" in anom:
                lines.append(
                    f"    parser-diff: {anom['field']}: urlsplit={anom['urlsplit']!r} "
                    f"urlparse={anom['urlparse']!r}"
                )
            elif "human" in anom:
                lines.append(
                    f"    parser-diff: human-host={anom['human']!r} parsed={anom['parsed']!r}"
                )
        if f.recommendation:
            lines.append(f"    recommendation: {f.recommendation}")
    return "\n".join(lines) + "\n"


def _format_json(findings: list[Finding]) -> str:
    return json.dumps([f.to_dict() for f in findings], indent=2, ensure_ascii=False) + "\n"


def _load_rules_or_default(rules_path: str | None,
                           err: IO[str] | None = None) -> Allowlist | None:
    if err is None:
        err = sys.stderr
    if rules_path is None:
        return allowlist_default()
    try:
        return load_rules(rules_path)
    except FileNotFoundError:
        print(f"error: rules file not found: {rules_path}", file=err)
        return None
    except (ValueError, json.JSONDecodeError) as exc:
        print(f"error: bad rules file: {exc}", file=err)
        return None


def main(argv: Sequence[str] | None = None,
        stdin_input: str | None = None,
        stdout: IO[str] | None = None,
        stderr: IO[str] | None = None) -> int:
    """Argument-driven entrypoint.

    Parameters
    ----------
    argv : list of strings, optional
        Argument vector to parse. Defaults to ``sys.argv[1:]``.
    stdin_input : str, optional
        If provided, used as the input for ``-`` (stdin) file mode.
        Useful for tests that can't capture pytest's stdin.
    stdout, stderr : file-like, optional
        Output streams. Defaults to ``sys.stdout`` and ``sys.stderr``.
    """
    if stdout is None:
        stdout = sys.stdout
    if stderr is None:
        stderr = sys.stderr
    assert stdout is not None and stderr is not None  # for type-checkers

    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.version:
        print(f"urlcanary {__version__}", file=stdout)
        return EXIT_OK
    if args.help:
        parser.print_help(file=stdout)
        return EXIT_OK

    if args.fuzz:
        if not args.url_or_file:
            print("error: --fuzz requires a seed URL", file=stderr)
            return EXIT_BAD_RULES
        corpus = fuzz(args.url_or_file, count=args.count)
        output = "\n".join(corpus) + ("\n" if corpus else "")
        if args.output:
            _write_output(args.output, output)
        else:
            stdout.write(output)
        return EXIT_OK

    if not args.url_or_file:
        print("error: URL or file required (or use --fuzz SEED)", file=stderr)
        return EXIT_BAD_RULES

    rules = _load_rules_or_default(args.rules, err=stderr)
    if rules is None:
        return EXIT_BAD_RULES

    # Decide: is this a URL or a file?
    if _looks_like_a_url(args.url_or_file):
        # Treat as a single URL even if it contains a newline — the parser
        # will raise on genuinely unparseable input and the rule engine
        # will flag control characters.
        findings = scan([args.url_or_file], rules=rules)
    elif _looks_like_file(args.url_or_file):
        try:
            if args.url_or_file == "-" and stdin_input is not None:
                # Use a StringIO over the supplied string so tests don't
                # have to monkeypatch sys.stdin.
                _orig_stdin = sys.stdin
                sys.stdin = io.StringIO(stdin_input)
                try:
                    findings = scan_file(args.url_or_file, rules=rules)
                finally:
                    sys.stdin = _orig_stdin
            else:
                findings = scan_file(args.url_or_file, rules=rules)
        except (FileNotFoundError, IsADirectoryError, OSError) as exc:
            print(f"error: cannot open input: {exc}", file=stderr)
            return EXIT_BAD_RULES
    else:
        findings = scan([args.url_or_file], rules=rules)

    output = _format_json(findings) if args.format == "json" else _format_text(findings)
    if args.output:
        _write_output(args.output, output)
    else:
        stdout.write(output)

    if not args.exit_code:
        return EXIT_OK

    blocked = blocked_findings(findings, args.deny_on)
    if findings and all(f.severity == Severity.OK for f in findings):
        return EXIT_OK
    if any(f.severity == Severity.CRITICAL and severity_at_least(Severity.CRITICAL, args.deny_on) for f in findings):
        return EXIT_FINDING
    if any(f.notes and f.notes[0].startswith("urlsplit parse error") for f in findings):
        return EXIT_PARSE
    if blocked:
        return EXIT_FINDING
    return EXIT_OK


def _looks_like_a_url(s: str) -> bool:
    """Heuristic: does this arg look like a URL rather than a filesystem path?

    A URL has a scheme separator (``://``) or a single-colon scheme
    followed by an authority/path (``javascript:``, ``data:``,
    ``mailto:``, ``file:``). Filesystem paths either have a leading
    ``/`` or ``./`` or are bare filenames.

    The single-colon scheme heuristic is strict: the scheme part must
    be a plausible RFC-3986 scheme token (alpha-numeric + ``+-`` and
    ``.``, starting with a letter), AND the part after the colon must
    not start with a ``/`` (which would make it a filesystem path like
    ``foo:./bar`` or ``./urls.txt:rest``).
    """
    if not s:
        return False
    if "://" in s:
        return True
    # Single-colon schemes (no //) — only treat as URL if the part before
    # the colon is a valid scheme token AND the part after is non-empty
    # AND does not look like a filesystem path component.
    if ":" in s:
        head, _, rest = s.partition(":")
        if not head:
            return False
        if not (head[0].isalpha() and all(c.isalnum() or c in "+-." for c in head)):
            return False
        if not rest:
            return False
        # Bare path-like after the colon → treat as a filesystem path.
        # ``foo:bar`` is a relative path; ``./urls.txt:rest`` is a path;
        # only schemes whose body looks like content (no leading slash /
        # dot) are URLs.
        if rest.startswith("/") or rest.startswith("./") or rest.startswith("../"):
            return False
        # If the rest looks like a bare filename (no slashes, no dots,
        # alphanumeric + dash/underscore only), treat as a filesystem path.
        if "/" not in rest and "." not in rest and all(c.isalnum() or c in "-_" for c in rest):
            return False
        return True
    return False


def _looks_like_file(s: str) -> bool:
    """Heuristic: does this arg look like a filesystem path?
    Used after ``_looks_like_a_url`` has been checked.
    """
    if s == "-":
        return True
    if "/" in s or s.endswith(".txt"):
        return True
    return False


def _write_output(path: str, content: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)


def _cli_main() -> int:
    """Console-script entrypoint. Returns the exit code."""
    return main()


if __name__ == "__main__":
    raise SystemExit(_cli_main())
