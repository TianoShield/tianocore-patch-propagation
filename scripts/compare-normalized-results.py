#!/usr/bin/env -S uv run --quiet python
"""Compare two harness results.json files after documented normalization.

This is a **normalized, canonicalized structural comparator**. It removes
ONLY the documented volatile fields, canonicalizes identity-bearing lists by
their stable keys (``results`` by ``slug``, ``results[*].targets`` by ``id``,
``scored_targets`` by ``(cve, target_id)``) so ordering cannot mask or fake a
difference, and then deep-compares everything else: all scientific outputs,
per-target verdicts, verification results, and metrics. Duplicate or missing
identities are rejected before comparison. Any nonvolatile difference is
reported with its JSON path and makes the comparison fail. Other lists (for
example evidence strings) are compared positionally. This is the committed
definition of "semantically identical after documented normalization"; a run
produced with ``--deterministic`` should already be byte-identical at one
commit.

Documented volatile fields:

* ``generated_at`` — wall-clock timestamp (absent in deterministic mode).
* ``repo_commit`` — differs across commits; the compared science must not.
* ``results[*].analyzer_timing`` — in-process timing measurements.
* ``results[*].cli_timing.wall_clock_s`` — subprocess wall-clock. The CLI
  ``exit_code`` inside ``cli_timing`` is scientific and IS compared.

Usage:
    uv run python scripts/compare-normalized-results.py A/results.json B/results.json
"""

from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path
from typing import Any


VOLATILE_TOP_LEVEL_FIELDS = ("generated_at", "repo_commit")
VOLATILE_RESULT_FIELDS = ("analyzer_timing",)
VOLATILE_CLI_TIMING_FIELDS = ("wall_clock_s",)


class ComparatorInputError(ValueError):
    """Raised when identity-bearing lists carry duplicate/missing identities."""


def _keyed(items: list, key_fields: tuple[str, ...], path: str) -> dict[str, Any]:
    """Canonicalize a list into a mapping keyed by its stable identity."""
    keyed: dict[str, Any] = {}
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            raise ComparatorInputError(f"{path}[{index}] is not an object")
        values = [item.get(field) for field in key_fields]
        if any(value in (None, "") for value in values):
            raise ComparatorInputError(
                f"{path}[{index}] is missing identity field(s) "
                f"{'/'.join(key_fields)}"
            )
        identity = "/".join(str(value) for value in values)
        if identity in keyed:
            raise ComparatorInputError(
                f"{path} contains duplicate identity {identity!r}"
            )
        keyed[identity] = item
    return keyed


def normalize(payload: dict[str, Any]) -> dict[str, Any]:
    """Deep-copy *payload*, drop volatile fields, canonicalize identities."""
    if not isinstance(payload, dict):
        raise ComparatorInputError("top-level payload is not an object")
    normalized = copy.deepcopy(payload)
    for field in VOLATILE_TOP_LEVEL_FIELDS:
        normalized.pop(field, None)
    results = normalized.get("results", [])
    if not isinstance(results, list):
        raise ComparatorInputError("results is not a list")
    for index, result in enumerate(results):
        if not isinstance(result, dict):
            raise ComparatorInputError(f"results[{index}] is not an object")
        for field in VOLATILE_RESULT_FIELDS:
            result.pop(field, None)
        cli_timing = result.get("cli_timing")
        if isinstance(cli_timing, dict):
            for field in VOLATILE_CLI_TIMING_FIELDS:
                cli_timing.pop(field, None)
        targets = result.get("targets")
        if targets is not None and not isinstance(targets, list):
            raise ComparatorInputError(f"results[{index}].targets is not a list")
        if isinstance(targets, list):
            result["targets"] = _keyed(
                targets, ("id",), f"results[{index}].targets"
            )
    normalized["results"] = _keyed(results, ("slug",), "results")
    scored_targets = normalized.get("scored_targets")
    if scored_targets is not None and not isinstance(scored_targets, list):
        raise ComparatorInputError("scored_targets is not a list")
    if isinstance(scored_targets, list):
        normalized["scored_targets"] = _keyed(
            scored_targets, ("cve", "target_id"), "scored_targets"
        )
    return normalized


def diff(left: Any, right: Any, path: str = "$") -> list[str]:
    """Return human-readable differences between two normalized payloads."""
    if type(left) is not type(right):
        return [f"{path}: type {type(left).__name__} != {type(right).__name__}"]
    if isinstance(left, dict):
        differences = []
        for key in sorted(set(left) | set(right)):
            if key not in left:
                differences.append(f"{path}.{key}: only in second file")
            elif key not in right:
                differences.append(f"{path}.{key}: only in first file")
            else:
                differences.extend(diff(left[key], right[key], f"{path}.{key}"))
        return differences
    if isinstance(left, list):
        differences = []
        if len(left) != len(right):
            differences.append(
                f"{path}: list length {len(left)} != {len(right)}"
            )
        for index, (a, b) in enumerate(zip(left, right)):
            differences.extend(diff(a, b, f"{path}[{index}]"))
        return differences
    if left != right:
        return [f"{path}: {left!r} != {right!r}"]
    return []


def compare_files(first: Path, second: Path) -> list[str]:
    left = normalize(json.loads(first.read_text(encoding="utf-8")))
    right = normalize(json.loads(second.read_text(encoding="utf-8")))
    return diff(left, right)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    args = parser.parse_args(argv)
    try:
        differences = compare_files(args.first, args.second)
    except ComparatorInputError as exc:
        print(f"error: invalid comparison input: {exc}", file=sys.stderr)
        return 2
    if differences:
        print(f"NONVOLATILE DIFFERENCES: {len(differences)}", file=sys.stderr)
        for difference in differences:
            print(f"  {difference}", file=sys.stderr)
        return 1
    print(
        "semantically identical after documented normalization "
        f"(volatile fields: {', '.join(VOLATILE_TOP_LEVEL_FIELDS)}, "
        "results[*].analyzer_timing, results[*].cli_timing.wall_clock_s)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
