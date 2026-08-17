#!/usr/bin/env python3
"""Audit prepared candidate functions against frozen upstream pre/post sources.

This intentionally reports source lineage only. It does not invoke the
propagation classifier, but it deliberately **shares** the classifier's
parser, function extraction, text hashing, and AST hashing
(``tianoshield_propagate.analyzers``). Its exact/AST relationship labels are
therefore mechanical characterization / self-consistency evidence with
respect to the classifier — they are not an independent ground truth and
must not be reported as independent validation of classifier accuracy.
Independent review evidence (reviewer/model independence) is recorded in
``review-ledger.json``; source integrity is established separately by
re-fetching and byte-verifying each prepared file against its pinned remote
Git blob (``blob-verification.json``).
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

from tianoshield_propagate.analyzers.text import function_present, text_hash
from tianoshield_propagate.analyzers.treesitter import (
    ast_hash,
    find_function_node,
    parse_c,
    src_of,
)


REPO_ROOT = Path(__file__).resolve().parents[1]
BENCHMARK_ROOT = REPO_ROOT / "mock-supply-chain/stage2-downstream-benchmark"
PREPARATION_ROOT = (
    REPO_ROOT
    / "experiments/candidate-discovery/2026-07-downstream-candidates/preparation"
)
DEFAULT_OUTPUT = (
    REPO_ROOT
    / "experiments/candidate-discovery/2026-07-downstream-candidates/target-lineage.json"
)
DEFAULT_BLOB_LEDGER = (
    REPO_ROOT
    / "experiments/candidate-discovery/2026-07-downstream-candidates"
    / "blob-verification.json"
)
GENERATED_BY = "scripts/audit-candidate-target-lineage.py"

BENCHMARKS = {
    "hashpe": {
        "cve": "CVE-2024-38797",
        "function": "HashPeImageByType",
    },
    "pixiefail": {
        "cve": "CVE-2023-45234",
        "function": "PxeBcHandleDhcp6Offer",
    },
}


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _function_source(src: str, function: str) -> str | None:
    node = find_function_node(parse_c(src), function)
    return None if node is None else src_of(node)


def _function_hashes(src: str, function: str) -> tuple[str | None, str | None]:
    scoped_src = _function_source(src, function)
    return (
        None if scoped_src is None else text_hash(scoped_src),
        ast_hash(src, function),
    )


def _single_source(directory: Path) -> Path:
    sources = sorted(path for path in directory.rglob("*") if path.is_file())
    if len(sources) != 1:
        raise ValueError(f"expected one upstream source under {directory}, found {len(sources)}")
    return sources[0]


def _repo_relative_path(repo_root: Path, value: str, field: str) -> Path:
    relative = Path(value)
    if relative.is_absolute():
        raise ValueError(f"{field} must be repository-relative: {value}")
    resolved = (repo_root / relative).resolve()
    try:
        resolved.relative_to(repo_root.resolve())
    except ValueError as exc:
        raise ValueError(f"{field} escapes the repository: {value}") from exc
    return resolved


def _load_blob_ledger(
    blob_ledger_path: Path | None,
) -> dict[tuple[str, str], dict[str, Any]] | None:
    """Load the source-blob verification ledger keyed by (cve, target_id).

    The ledger is produced by scripts/verify-prepared-target-blobs.py, which
    independently extracts each source blob from the pinned Git object. When
    present, it supplies a non-null, traceable git_blob_sha for every record.
    """
    if blob_ledger_path is None or not blob_ledger_path.is_file():
        return None
    ledger = json.loads(blob_ledger_path.read_text(encoding="utf-8"))
    verified: dict[tuple[str, str], dict[str, Any]] = {}
    for record in ledger["records"]:
        if not record.get("byte_match") or record.get("three_way_match") is False:
            raise ValueError(
                "blob-verification ledger records a byte or three-way hash "
                f"mismatch for {record.get('cve')}/{record.get('target_id')}; "
                "refusing to join an unverified source blob"
            )
        verified[(record["cve"], record["target_id"])] = record
    return verified


def _relationship(
    *,
    function_found: bool,
    text: str | None,
    ast: str | None,
    pre_text: str,
    post_text: str,
    pre_ast: str,
    post_ast: str,
) -> str:
    if not function_found:
        return "function_absent"
    if text == pre_text:
        return "exact_pre"
    if text == post_text:
        return "exact_post"
    if ast == pre_ast:
        return "ast_pre_equivalent"
    if ast == post_ast:
        return "ast_post_equivalent"
    return "divergent"


def audit_targets(
    *,
    repo_root: Path = REPO_ROOT,
    benchmark_root: Path = BENCHMARK_ROOT,
    preparation_root: Path = PREPARATION_ROOT,
    blob_ledger_path: Path | None = DEFAULT_BLOB_LEDGER,
) -> list[dict[str, Any]]:
    """Return deterministic lineage records for every prepared target."""
    repo_root = repo_root.resolve()
    blob_ledger = _load_blob_ledger(blob_ledger_path)
    records: list[dict[str, Any]] = []

    for benchmark_name, expected in sorted(BENCHMARKS.items()):
        benchmark_dir = benchmark_root / benchmark_name
        downstream_dir = benchmark_dir / "downstream"
        prepared_files = {
            path.resolve()
            for path in downstream_dir.rglob("*")
            if path.is_file()
        }
        audited_files: set[Path] = set()

        pre_src = _single_source(benchmark_dir / "upstream/pre").read_text(encoding="utf-8")
        post_src = _single_source(benchmark_dir / "upstream/post").read_text(encoding="utf-8")
        function = expected["function"]
        pre_text, pre_ast = _function_hashes(pre_src, function)
        post_text, post_ast = _function_hashes(post_src, function)
        if None in (pre_text, pre_ast, post_text, post_ast):
            raise ValueError(
                f"upstream pre/post source for {benchmark_name} must define {function}"
            )

        preparation_files = sorted(
            (preparation_root / benchmark_name).glob("*.preparation.json")
        )
        for preparation_path in preparation_files:
            preparation = json.loads(preparation_path.read_text(encoding="utf-8"))
            if preparation.get("cve") != expected["cve"]:
                raise ValueError(f"unexpected CVE in {preparation_path}")
            if preparation.get("function") != function:
                raise ValueError(f"unexpected function in {preparation_path}")

            prepared_path = _repo_relative_path(
                repo_root, preparation["prepared_path"], "prepared_path"
            )
            try:
                prepared_path.relative_to(downstream_dir.resolve())
            except ValueError as exc:
                raise ValueError(
                    f"prepared_path is outside {benchmark_name}/downstream: "
                    f"{preparation['prepared_path']}"
                ) from exc
            if not prepared_path.is_file():
                raise ValueError(f"prepared target does not exist: {preparation['prepared_path']}")
            audited_files.add(prepared_path)

            source_path = Path(preparation["source_path"])
            if source_path.is_absolute() or ".." in source_path.parts:
                raise ValueError(
                    f"source_path must be repository-relative: {preparation['source_path']}"
                )

            computed_sha256 = _sha256(prepared_path)
            recorded_sha256 = preparation["source_sha256"]
            if computed_sha256 != recorded_sha256:
                raise ValueError(
                    f"source_sha256 mismatch for {preparation['prepared_path']}: "
                    f"prepared={computed_sha256} preparation={recorded_sha256}"
                )

            target_id = prepared_path.parent.name
            git_blob_sha = None
            if blob_ledger is not None:
                ledger_key = (preparation["cve"], target_id)
                if ledger_key not in blob_ledger:
                    raise ValueError(
                        "blob-verification ledger is missing record for "
                        f"{ledger_key}; rerun "
                        "scripts/verify-prepared-target-blobs.py"
                    )
                verified = blob_ledger[ledger_key]
                if verified["prepared_sha256"] != computed_sha256:
                    raise ValueError(
                        f"blob-verification ledger hash disagrees with prepared "
                        f"file for {ledger_key}: ledger="
                        f"{verified['prepared_sha256']} prepared={computed_sha256}"
                    )
                git_blob_sha = verified["git_blob_sha"]

            src = prepared_path.read_text(encoding="utf-8")
            found = function_present(src, function)
            normalized_text_hash, normalized_ast_hash = _function_hashes(src, function)
            records.append(
                {
                    "auto_relationship": _relationship(
                        function_found=found,
                        text=normalized_text_hash,
                        ast=normalized_ast_hash,
                        pre_text=pre_text,
                        post_text=post_text,
                        pre_ast=pre_ast,
                        post_ast=post_ast,
                    ),
                    "candidate_id": preparation["candidate_id"],
                    "cve": preparation["cve"],
                    "function": function,
                    "function_found": found,
                    "git_blob_sha": git_blob_sha,
                    "normalized_ast_hash": normalized_ast_hash,
                    "normalized_text_hash": normalized_text_hash,
                    "resolved_ref": preparation.get("resolved_ref"),
                    "source_path": source_path.as_posix(),
                    "source_sha256": computed_sha256,
                    "target_id": target_id,
                    "upstream_post_ast_hash": post_ast,
                    "upstream_post_text_hash": post_text,
                    "upstream_pre_ast_hash": pre_ast,
                    "upstream_pre_text_hash": pre_text,
                }
            )

        missing_records = sorted(str(path) for path in prepared_files - audited_files)
        extra_records = sorted(str(path) for path in audited_files - prepared_files)
        if missing_records or extra_records:
            raise ValueError(
                f"prepared target/preparation mismatch for {benchmark_name}: "
                f"missing preparation={missing_records}, extra preparation={extra_records}"
            )

    keys = [(record["cve"], record["target_id"]) for record in records]
    duplicates = sorted({key for key in keys if keys.count(key) > 1})
    if duplicates:
        raise ValueError(f"non-unique (cve, target_id) records: {duplicates}")
    return sorted(records, key=lambda record: (record["cve"], record["target_id"]))


def write_audit(
    output_path: Path,
    *,
    repo_root: Path = REPO_ROOT,
    benchmark_root: Path = BENCHMARK_ROOT,
    preparation_root: Path = PREPARATION_ROOT,
    blob_ledger_path: Path | None = DEFAULT_BLOB_LEDGER,
) -> None:
    payload = {
        "generated_by": GENERATED_BY,
        "records": audit_targets(
            repo_root=repo_root,
            benchmark_root=benchmark_root,
            preparation_root=preparation_root,
            blob_ledger_path=blob_ledger_path,
        ),
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "output",
        nargs="?",
        type=Path,
        default=DEFAULT_OUTPUT,
        help=f"output JSON path (default: {DEFAULT_OUTPUT.relative_to(REPO_ROOT)})",
    )
    args = parser.parse_args()
    write_audit(args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
