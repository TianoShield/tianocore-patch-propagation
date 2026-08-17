#!/usr/bin/env -S uv run --quiet python
"""Collect deterministic, read-only GitHub lineage evidence for candidates.

The collector invokes only ``gh api <endpoint>`` GET requests. It stores API
response bodies separately from a compact normalized summary and derives only
repository-lineage eligibility; it makes no target-file or vulnerability claim.
"""

from __future__ import annotations

import argparse
import ctypes
from datetime import datetime, timezone
import errno
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Callable

import yaml


REPO_ROOT = Path(__file__).resolve().parent.parent
UPSTREAM_REPO = "tianocore/edk2"
UPSTREAM_BRANCH = "master"
SCHEMA_VERSION = "0.1"
HTTP_STATUS_PATTERN = re.compile(r"\bHTTP\s+(\d{3})\b", re.IGNORECASE)
SAFE_CANDIDATE_ID_PATTERN = re.compile(r"[A-Za-z0-9._-]+")
FULL_SHA_PATTERN = re.compile(r"[0-9a-f]{40}")
SUPPORTED_REPOSITORY_KINDS = {"fork-network", "standalone"}

GH_API_COMMAND_TEMPLATES = {
    "candidate_commit": [
        "gh",
        "api",
        "/repos/{OWNER}/{REPO}/commits/{TARGET_SHA}",
    ],
    "compare": [
        "gh",
        "api",
        "/repos/tianocore/edk2/compare/master...{OWNER}:{TARGET_SHA}",
    ],
    "repository": ["gh", "api", "/repos/{OWNER}/{REPO}"],
    "upstream_commit": [
        "gh",
        "api",
        "/repos/tianocore/edk2/commits/{TARGET_SHA}",
    ],
}


class EvidenceValidationError(ValueError):
    """Raised when successful API evidence is malformed or contradictory."""


def _sorted(value: Any) -> Any:
    """Recursively return mappings in lexicographic key order."""
    if isinstance(value, dict):
        return {key: _sorted(value[key]) for key in sorted(value)}
    if isinstance(value, list):
        return [_sorted(item) for item in value]
    return value


def _http_status(payload: Any, stderr: str) -> int | None:
    if isinstance(payload, dict):
        status = payload.get("status")
        if isinstance(status, int):
            return status
        if isinstance(status, str) and status.isdigit():
            return int(status)
    match = HTTP_STATUS_PATTERN.search(stderr or "")
    return int(match.group(1)) if match else None


def _api_get(endpoint: str) -> tuple[Any, dict[str, Any]]:
    process = subprocess.run(
        ["gh", "api", endpoint],
        capture_output=True,
        text=True,
        check=False,
    )
    try:
        payload = json.loads(process.stdout) if process.stdout.strip() else {}
    except json.JSONDecodeError:
        payload = {}

    if process.returncode == 0:
        return payload, {"ok": True}
    return payload, {
        "http_status": _http_status(payload, process.stderr),
        "ok": False,
    }


def _required(mapping: Any, field: str, context: str) -> Any:
    if not isinstance(mapping, dict) or field not in mapping:
        raise EvidenceValidationError(f"{context} missing required field {field}")
    return mapping[field]


def _candidate_commit_summary(
    payload: Any,
    request_summary: dict[str, Any],
    requested_sha: str,
) -> dict[str, Any]:
    if not request_summary["ok"]:
        return request_summary

    returned_sha = _required(payload, "sha", "candidate commit response")
    if returned_sha != requested_sha:
        raise EvidenceValidationError(
            "candidate commit response does not match requested SHA "
            f"{requested_sha}: returned {returned_sha}"
        )
    html_url = _required(payload, "html_url", "candidate commit response")
    return {"html_url": html_url, "ok": True, "sha": returned_sha}


def _compare_summary(
    payload: Any,
    request_summary: dict[str, Any],
) -> dict[str, Any]:
    if not request_summary["ok"]:
        return request_summary

    status = _required(payload, "status", "compare response")
    ahead_by = _required(payload, "ahead_by", "compare response")
    behind_by = _required(payload, "behind_by", "compare response")
    merge_base = _required(payload, "merge_base_commit", "compare response")
    merge_base_sha = _required(
        merge_base,
        "sha",
        "compare response merge_base_commit",
    )
    html_url = _required(payload, "html_url", "compare response")
    return {
        "ahead_by": ahead_by,
        "behind_by": behind_by,
        "html_url": html_url,
        "merge_base_sha": merge_base_sha,
        "ok": True,
        "status": status,
    }


def _repository_summary(
    payload: Any,
    request_summary: dict[str, Any],
) -> dict[str, Any]:
    if not request_summary["ok"]:
        return request_summary
    if not isinstance(payload, dict):
        return {"ok": False}
    return {
        "archived": payload.get("archived"),
        "default_branch": payload.get("default_branch"),
        "fork": payload.get("fork"),
        "ok": True,
        "pushed_at": payload.get("pushed_at"),
    }


def _upstream_commit_summary(
    payload: Any,
    request_summary: dict[str, Any],
) -> dict[str, Any]:
    if not request_summary["ok"]:
        return request_summary
    if not isinstance(payload, dict):
        return {"ok": True}
    summary: dict[str, Any] = {"ok": True}
    if "sha" in payload:
        summary["sha"] = payload["sha"]
    if "html_url" in payload:
        summary["html_url"] = payload["html_url"]
    return summary


def _timestamp(clock: Callable[[], datetime] | None) -> str:
    instant = datetime.now(timezone.utc) if clock is None else clock()
    if instant.tzinfo is None:
        instant = instant.replace(tzinfo=timezone.utc)
    return instant.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def collect_candidate_evidence(
    candidate: dict[str, Any],
    clock: Callable[[], datetime] | None = None,
) -> dict[str, dict[str, Any]]:
    """Collect raw API bodies and normalized evidence for one candidate."""
    candidate_id = candidate["id"]
    repo_slug = candidate["repo_slug"]
    requested_sha = candidate["resolved_sha"]
    repository_kind = candidate["repository_kind"]
    try:
        owner, _repo = repo_slug.split("/", 1)
    except ValueError as exc:
        raise EvidenceValidationError(
            f"candidate {candidate_id} has invalid repo_slug {repo_slug!r}"
        ) from exc

    raw: dict[str, Any] = {}
    summary: dict[str, Any] = {
        "candidate_id": candidate_id,
        "repository_kind": repository_kind,
        "repo_slug": repo_slug,
        "requested_sha": requested_sha,
        "retrieved_at": _timestamp(clock),
    }

    if repository_kind == "fork-network":
        compare_endpoint = (
            f"/repos/{UPSTREAM_REPO}/compare/"
            f"{UPSTREAM_BRANCH}...{owner}:{requested_sha}"
        )
        compare_payload, compare_request = _api_get(compare_endpoint)
        raw["compare"] = compare_payload
    elif repository_kind == "standalone":
        repository_payload, repository_request = _api_get(f"/repos/{repo_slug}")
        raw["repository"] = repository_payload
        summary["repository"] = _repository_summary(
            repository_payload,
            repository_request,
        )

        upstream_payload, upstream_request = _api_get(
            f"/repos/{UPSTREAM_REPO}/commits/{requested_sha}"
        )
        raw["upstream_commit"] = upstream_payload
        summary["upstream_commit"] = _upstream_commit_summary(
            upstream_payload,
            upstream_request,
        )
    else:
        raise EvidenceValidationError(
            f"candidate {candidate_id} has unsupported repository_kind "
            f"{repository_kind!r}"
        )

    candidate_payload, candidate_request = _api_get(
        f"/repos/{repo_slug}/commits/{requested_sha}"
    )
    raw["candidate_commit"] = candidate_payload
    summary["candidate_commit"] = _candidate_commit_summary(
        candidate_payload,
        candidate_request,
        requested_sha,
    )
    if repository_kind == "fork-network":
        summary["compare"] = _compare_summary(compare_payload, compare_request)
    return {"raw": raw, "summary": summary}


def _incomplete() -> dict[str, Any]:
    return {
        "disposition": "evidence-incomplete",
        "eligibility_basis": None,
        "eligible": False,
        "reason_code": "EVIDENCE_INCOMPLETE",
    }


def derive_eligibility(
    candidate: dict[str, Any],
    summary: dict[str, Any],
) -> dict[str, Any]:
    """Derive repository-lineage eligibility from collected evidence."""
    commit = summary.get("candidate_commit", {})
    if not commit.get("ok") or commit.get("sha") != candidate.get("resolved_sha"):
        return _incomplete()

    if candidate.get("repository_kind") == "fork-network":
        compare = summary.get("compare", {})
        if not compare.get("ok"):
            return _incomplete()
        ahead_by = compare.get("ahead_by")
        if isinstance(ahead_by, int) and not isinstance(ahead_by, bool):
            if ahead_by > 0:
                return {
                    "disposition": "eligible",
                    "eligibility_basis": "repository_lineage",
                    "eligible": True,
                    "reason_code": None,
                }
            if ahead_by == 0:
                return {
                    "disposition": "rejected",
                    "eligibility_basis": None,
                    "eligible": False,
                    "reason_code": "PURE_UPSTREAM_ANCESTOR",
                }
        return _incomplete()

    if candidate.get("repository_kind") == "standalone":
        repository = summary.get("repository", {})
        upstream_commit = summary.get("upstream_commit", {})
        if (
            repository.get("ok")
            and repository.get("fork") is False
            and upstream_commit.get("ok") is False
            and upstream_commit.get("http_status") == 422
        ):
            return {
                "disposition": "eligible",
                "eligibility_basis": "repository_lineage",
                "eligible": True,
                "reason_code": None,
            }
    return _incomplete()


def build_summary(candidate_results: list[dict[str, Any]]) -> dict[str, Any]:
    """Return a deterministic summary ordered by candidate id and mapping key."""
    candidates = sorted(candidate_results, key=lambda item: item["candidate_id"])
    return _sorted({"candidates": candidates})


def _manifest_path_for_summary(path: Path) -> str:
    return Path(os.path.relpath(path.resolve(), REPO_ROOT)).as_posix()


def _write_json(path: Path, value: Any) -> None:
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def _load_manifest(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as stream:
        document = yaml.safe_load(stream)
    if not isinstance(document, dict) or not isinstance(
        document.get("candidates"), list
    ):
        raise EvidenceValidationError("manifest must contain a candidates list")
    return document


def _candidate_file_id(candidate_id: Any) -> str:
    if not isinstance(candidate_id, str) or not SAFE_CANDIDATE_ID_PATTERN.fullmatch(
        candidate_id
    ):
        raise EvidenceValidationError(f"unsafe candidate id {candidate_id!r}")
    return candidate_id


def validate_manifest_candidates(document: dict[str, Any]) -> list[dict[str, Any]]:
    """Validate every candidate before any API call or filesystem write.

    Rejects duplicate candidate ids so two candidates can never silently
    overwrite each other's raw evidence files.
    """
    validated: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for index, candidate in enumerate(document["candidates"]):
        context = f"candidates[{index}]"
        if not isinstance(candidate, dict):
            raise EvidenceValidationError(f"{context} must be a mapping")
        candidate_id = _candidate_file_id(candidate.get("id"))
        if candidate_id in seen_ids:
            raise EvidenceValidationError(
                f"duplicate candidate id {candidate_id!r}: candidate ids must be "
                "unique because raw evidence files are keyed by candidate id"
            )
        seen_ids.add(candidate_id)

        repo_slug = candidate.get("repo_slug")
        if not isinstance(repo_slug, str) or repo_slug.count("/") != 1:
            raise EvidenceValidationError(
                f"{context} ({candidate_id}) has invalid repo_slug {repo_slug!r}"
            )
        resolved_sha = candidate.get("resolved_sha")
        if not isinstance(resolved_sha, str) or not FULL_SHA_PATTERN.fullmatch(
            resolved_sha
        ):
            raise EvidenceValidationError(
                f"{context} ({candidate_id}) requires a full 40-character "
                f"lowercase resolved_sha, got {resolved_sha!r}"
            )
        repository_kind = candidate.get("repository_kind")
        if repository_kind not in SUPPORTED_REPOSITORY_KINDS:
            raise EvidenceValidationError(
                f"{context} ({candidate_id}) has unsupported repository_kind "
                f"{repository_kind!r}"
            )
        validated.append(candidate)
    return sorted(validated, key=lambda item: item["id"])


def _atomic_exchange(first: Path, second: Path) -> None:
    """Atomically exchange two existing paths on supported POSIX platforms."""
    libc = ctypes.CDLL(None, use_errno=True)
    first_bytes = os.fsencode(first)
    second_bytes = os.fsencode(second)

    if sys.platform == "darwin" and hasattr(libc, "renameatx_np"):
        # macOS: renameatx_np(..., RENAME_SWAP).
        function = libc.renameatx_np
        function.argtypes = [
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_uint,
        ]
        function.restype = ctypes.c_int
        result = function(-2, first_bytes, -2, second_bytes, 0x00000002)
    elif sys.platform.startswith("linux") and hasattr(libc, "renameat2"):
        # Linux/glibc: renameat2(..., RENAME_EXCHANGE).
        function = libc.renameat2
        function.argtypes = [
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_uint,
        ]
        function.restype = ctypes.c_int
        result = function(-100, first_bytes, -100, second_bytes, 0x00000002)
    else:
        raise OSError(
            errno.ENOTSUP,
            "atomic directory exchange is unavailable on this platform",
        )

    if result != 0:
        error_number = ctypes.get_errno()
        raise OSError(error_number, os.strerror(error_number))


def _publish(staging: Path, output: Path) -> None:
    """Atomically publish a complete staged evidence tree.

    The first publication is one atomic rename. Replacements use the native
    macOS/Linux atomic exchange primitive, so readers see either the complete
    previous tree or the complete new tree—never a missing/partial destination.
    After a successful exchange, ``staging`` names the retired previous tree;
    cleanup is best-effort and cannot invalidate the newly published output.
    """
    if not output.exists():
        os.rename(staging, output)
        return

    _atomic_exchange(staging, output)
    try:
        shutil.rmtree(staging)
    except OSError as exc:
        print(
            f"warning: evidence published successfully but the retired tree "
            f"could not be removed ({staging}): {exc}",
            file=sys.stderr,
        )


def run(
    manifest_path: Path,
    output: Path,
    clock: Callable[[], datetime] | None = None,
) -> int:
    document = _load_manifest(manifest_path)
    try:
        candidates = validate_manifest_candidates(document)
    except EvidenceValidationError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    # Collect into a fresh sibling staging directory and publish it (with
    # rollback; see _publish) only after every candidate and the summary
    # validated. A failure preserves any previous valid destination
    # unchanged, and a successful replacement cannot leave stale raw files
    # from removed candidates behind.
    output.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(
        tempfile.mkdtemp(prefix=f".{output.name}.staging-", dir=output.parent)
    )
    try:
        raw_dir = staging / "raw"
        raw_dir.mkdir()

        candidate_results: list[dict[str, Any]] = []
        for candidate in candidates:
            candidate_id = candidate["id"]
            try:
                evidence = collect_candidate_evidence(candidate, clock=clock)
            except EvidenceValidationError as exc:
                print(f"error: candidate {candidate_id}: {exc}", file=sys.stderr)
                return 1

            for endpoint_kind, body in evidence["raw"].items():
                _write_json(raw_dir / f"{candidate_id}-{endpoint_kind}.json", body)

            result = dict(evidence["summary"])
            result["repository_lineage"] = derive_eligibility(
                candidate,
                evidence["summary"],
            )
            candidate_results.append(result)
            if result["repository_lineage"]["disposition"] == "evidence-incomplete":
                print(
                    f"warning: candidate {candidate_id}: EVIDENCE_INCOMPLETE",
                    file=sys.stderr,
                )

        summary = build_summary(candidate_results)
        summary.update(
            {
                "gh_api_command_templates": GH_API_COMMAND_TEMPLATES,
                "manifest": _manifest_path_for_summary(manifest_path),
                "schema_version": SCHEMA_VERSION,
                "upstream_repo": UPSTREAM_REPO,
            }
        )
        _write_json(staging / "github-summary.json", _sorted(summary))
        try:
            _publish(staging, output)
        except OSError as exc:
            print(
                f"error: failed to publish evidence output: {exc}",
                file=sys.stderr,
            )
            return 1
    finally:
        if staging.exists():
            try:
                shutil.rmtree(staging)
            except OSError as exc:
                # Publication may already have committed atomically, in which
                # case this path is only the retired previous tree. Never turn
                # a successful publish into a false failure because best-effort
                # cleanup failed.
                print(
                    f"warning: unable to clean temporary evidence tree "
                    f"{staging}: {exc}",
                    file=sys.stderr,
                )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        return run(args.manifest, args.output)
    except (EvidenceValidationError, OSError, yaml.YAMLError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
