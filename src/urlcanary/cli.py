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


EXIT_OK, EXIT_FINDING, EXIT_PARSE, EXIT_BAD_RULES = 0, 1, 2, 3


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="urlcanary",
        description="URL parser-differential + allowlist gate. Flags SSRF and parser-confusion bypasses before they reach urlopen / requests.",
        add_help=False,  # We handle help/version ourselves for clean exit codes.
    )
    p.add_argument("-h", "--help", action="store_true", help="Show this help message and exit.")
    p.add_argument("--version", action="store_true", help="Show the urlcanary version and exit.")
    p.add_argument("url_or_file", nargs="?", default=None,
                   help="A URL to check, or a path to a file of one URL per line (use '-' for stdin). With --fuzz, this is the seed URL.")
    p.add_argument("--rules", default=None, help="Path to a JSON rules file (Allowlist schema).")
    p.add_argument("--format", choices=("text", "json"), default="text", help="Output format (default: text).")
    p.add_argument("--deny-on", choices=("low", "medium", "high", "critical"), default="medium",
                   help="Exit-code threshold (default: medium).")
    p.add_argument("--exit-code", action="store_true",
                   help="Use the standard exit codes (0/1/2/3). Default: text output only.")
    p.add_argument("--fuzz", action="store_true", help="Generate a bypass corpus from a seed URL (URL_OR_FILE is the seed).")
    p.add_argument("--count", type=int, default=50, help="Mutations to generate when --fuzz is set (default: 50).")
    p.add_argument("--output", default=None, help="Write output to a file instead of stdout.")
    return p


def _format_text(findings: list[Finding]) -> str:
    if not findings or all(f.severity == "ok" and not f.rule_violations and not f.parser_anomalies for f in findings):
        return "[ok] no findings\n"
    lines = []
    for f in findings:
        tag = f"[!] {f.severity.upper()}" if f.rule_violations else f"[{f.severity.upper()}]"
        lines.append(f"{tag} {f.url}")
        for note in f.notes:
            lines.append(f"    note: {note}")
        for v in f.rule_violations:
            lines.append(f"    rule: {v}")
        for anom in f.parser_anomalies:
            if "urlsplit" in anom and "urlparse" in anom:
                lines.append(f"    parser-diff: {anom['field']}: urlsplit={anom['urlsplit']!r} "
                             f"urlparse={anom['urlparse']!r}")
            elif "human" in anom:
                lines.append(f"    parser-diff: human-host={anom['human']!r} parsed={anom['parsed']!r}")
        if f.recommendation:
            lines.append(f"    recommendation: {f.recommendation}")
    return "\n".join(lines) + "\n"


def _format_json(findings: list[Finding]) -> str:
    return json.dumps([f.to_dict() for f in findings], indent=2, ensure_ascii=False) + "\n"


def _load_rules_or_default(rules_path: str | None, err: IO[str]) -> Allowlist | None:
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


def _looks_like_a_url(s: str) -> bool:
    """True if ``s`` looks like a URL rather than a filesystem path."""
    if not s:
        return False
    if "://" in s:
        return True
    if ":" in s:
        head, _, rest = s.partition(":")
        if not head or not rest:
            return False
        if not (head[0].isalpha() and all(c.isalnum() or c in "+-." for c in head)):
            return False
        # Bare path-like after the colon → filesystem path, not a URL.
        if rest.startswith(("/", "./", "../")):
            return False
        if "/" not in rest and "." not in rest and all(c.isalnum() or c in "-_" for c in rest):
            return False
        return True
    return False


def _looks_like_file(s: str) -> bool:
    """True if ``s`` looks like a filesystem path (after URL check)."""
    return s == "-" or "/" in s or s.endswith(".txt")


def _write_output(path: str, content: str) -> None:
    """Write ``content`` to ``path`` using UTF-8 encoding."""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)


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
        If provided, used as the input for ``-`` (stdin) file mode. Useful
        for tests that can't capture pytest's stdin.
    stdout, stderr : file-like, optional
        Output streams. Defaults to ``sys.stdout`` and ``sys.stderr``.
    """
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr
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

    if _looks_like_a_url(args.url_or_file):
        findings = scan([args.url_or_file], rules=rules)
    elif _looks_like_file(args.url_or_file):
        try:
            if args.url_or_file == "-" and stdin_input is not None:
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


if __name__ == "__main__":
    raise SystemExit(main())