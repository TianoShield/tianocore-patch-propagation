"""Command-line interface.

Two equivalent invocation shapes are supported:

    tianoshield-propagate run manifest.yaml [flags]   # canonical
    tianoshield-propagate manifest.yaml [flags]       # back-compat (propagate.py shape)

The tool is advisory-only: it analyzes prepared local files and writes local
artifacts. It never posts externally, submits patches, or notifies vendors.

Exit codes: 0 = success (all declared expectations met, or none declared —
UNCERTAIN verdicts are a valid conservative outcome, not a failure);
1 = at least one declared expectation mismatched; 2 = manifest/IO/usage error.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Optional

import tianoshield_propagate
from tianoshield_propagate.engine import run_manifest
from tianoshield_propagate.models import PropagateError
from tianoshield_propagate.render.advisory import render_advisories
from tianoshield_propagate.render.markdown import render_markdown
from tianoshield_propagate.render.table import render_table
from tianoshield_propagate.report import reports_to_json, sanitize_report

SUBCOMMANDS = {"run"}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="tianoshield-propagate",
        description=(
            "Advisory-only patch-propagation analyzer for prepared C targets. "
            "Classifies downstream targets as VULNERABLE, ALREADY_PATCHED, "
            "NOT_APPLICABLE, or UNCERTAIN relative to an upstream pre/post patch "
            "pair, and emits structured evidence for human review. Exit codes: "
            "0 success, 1 declared-expectation mismatch, 2 manifest/IO error."
        ),
    )
    p.add_argument(
        "--version", action="version",
        version=f"%(prog)s {tianoshield_propagate.__version__}",
    )
    sub = p.add_subparsers(dest="command", required=True)
    runp = sub.add_parser("run", help="analyze one or more manifests")
    runp.add_argument("manifest", nargs="+", help="one or more manifest.yaml files")
    runp.add_argument("--json", action="store_true", help="emit JSON report to stdout instead of table")
    runp.add_argument("--write-json", type=Path, default=None, help="write JSON report to this path")
    runp.add_argument("--write-markdown", type=Path, default=None, help="write technical Markdown report to this path")
    runp.add_argument("--write-advisory", type=Path, default=None, help="write maintainer-facing advisory Markdown to this path")
    runp.add_argument(
        "--public-safe", action="store_true",
        help="suppress local absolute paths and fixture-only fields in all outputs "
             "(sensitive JSON fields become null; schema still validates)",
    )
    runp.add_argument("--no-color", action="store_true", help="disable ANSI colors in the table")
    return p


def _run(args: argparse.Namespace) -> int:
    reports = [run_manifest(Path(m)) for m in args.manifest]
    rendered = [sanitize_report(r) for r in reports] if args.public_safe else reports

    if args.json:
        print(reports_to_json(rendered))
    else:
        for r in rendered:
            print(render_table(r, color=not args.no_color, public_safe=args.public_safe))

    if args.write_json is not None:
        args.write_json.parent.mkdir(parents=True, exist_ok=True)
        args.write_json.write_text(reports_to_json(rendered))

    if args.write_markdown is not None:
        args.write_markdown.parent.mkdir(parents=True, exist_ok=True)
        args.write_markdown.write_text(render_markdown(rendered, public_safe=args.public_safe))

    if args.write_advisory is not None:
        args.write_advisory.parent.mkdir(parents=True, exist_ok=True)
        args.write_advisory.write_text(render_advisories(rendered, public_safe=args.public_safe))

    # Exit 1 only when a target with a DECLARED expectation mismatched.
    mismatch = any(
        t.expected_verdict is not None and not t.matches_expectation
        for r in reports for t in r.targets
    )
    return 1 if mismatch else 0


def main(argv: Optional[list[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    # Back-compat: `propagate.py manifest.yaml ...` (no subcommand).
    if argv and argv[0] not in SUBCOMMANDS and not argv[0].startswith("-"):
        argv.insert(0, "run")
    try:
        args = build_parser().parse_args(argv)
        return _run(args)
    except PropagateError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
