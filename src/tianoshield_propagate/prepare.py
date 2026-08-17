"""Read-only preparation of one authentic target from a local Git repository."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

import yaml

from tianoshield_propagate.models import PropagateError

IMMUTABLE_REF = re.compile(r"[0-9a-fA-F]{40}")
SAFE_TARGET_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


class PreparationError(PropagateError):
    pass


def _git(repo: Path, *args: str, check: bool = True) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True,
    )
    if check and proc.returncode:
        raise PreparationError(proc.stderr.strip() or f"git {' '.join(args)} failed")
    return proc.stdout


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _blob(repo: Path, commit: str, source_path: str) -> bytes:
    proc = subprocess.run(
        ["git", "-C", str(repo), "show", f"{commit}:{source_path}"],
        capture_output=True,
    )
    if proc.returncode:
        raise PreparationError(proc.stderr.decode(errors="replace").strip())
    return proc.stdout


def _grep_paths(repo: Path, commit: str, function: str) -> list[str]:
    # `-e` keeps a "-"-prefixed function string a literal pattern instead of a
    # git-grep option; `-z` returns NUL-terminated, unquoted paths.
    proc = subprocess.run(
        ["git", "-C", str(repo), "grep", "-l", "-z", "-F", "-e", function,
         commit, "--", "*.c"],
        capture_output=True, text=True,
    )
    if proc.returncode == 1:  # git grep: 1 = no matches
        return []
    if proc.returncode:  # >= 2 = search error, never evidence of absence
        raise PreparationError(
            f"SEARCH_ERROR: git grep failed (exit {proc.returncode}): "
            f"{proc.stderr.strip()}"
        )
    prefix = f"{commit}:"
    return sorted({entry.removeprefix(prefix)
                   for entry in proc.stdout.split("\0") if entry})


def _write_failure(output: Path, *, status: str, repo: Path, ref: str,
                   function: str, attempts: list[dict]) -> None:
    output.mkdir(parents=True, exist_ok=True)
    record = {
        "schema_version": "1.0", "input_kind": "authentic",
        "discovery_status": status, "requested_ref": ref,
        "repository": {"local_path": str(repo)}, "function": function,
        "search_attempts": attempts,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    (output / "preparation-failure.json").write_text(json.dumps(record, indent=2) + "\n")


def prepare_local_repository(
    *, repo: Path, ref: str, function: str, upstream_pre: Path,
    upstream_post: Path, output: Path, target_id: str, patch_id: str,
    source_path: str | None = None, filename: str | None = None,
    repo_url: str | None = None, history_depth: int = 20,
) -> dict:
    repo = repo.resolve()
    output = output.resolve()
    if not (repo / ".git").exists():
        raise PreparationError(f"not a local Git repository: {repo}")
    if output == repo or output.is_relative_to(repo):
        raise PreparationError("OUTPUT_INVALID: output must be outside the source repository")
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise PreparationError("OUTPUT_COLLISION: output must not exist or must be an empty directory")
    if not SAFE_TARGET_ID.fullmatch(target_id) or target_id in {".", ".."}:
        raise PreparationError("TARGET_ID_INVALID: target_id must be one safe path component")
    for label, path in (("upstream_pre", upstream_pre), ("upstream_post", upstream_post)):
        if not path.is_file():
            raise PreparationError(f"INPUT_INVALID: {label} is not a regular file: {path}")
    if not IMMUTABLE_REF.fullmatch(ref):
        raise PreparationError("REF_INVALID: ref must be a full 40-character commit SHA (immutable)")
    try:
        resolved = _git(repo, "rev-parse", "--verify", f"{ref}^{{commit}}").strip()
    except PreparationError as exc:
        raise PreparationError(f"REF_INVALID: {exc}") from exc
    if resolved.lower() != ref.lower():
        raise PreparationError(f"REF_INVALID: requested {ref}, got {resolved}")
    if history_depth < 0 or history_depth > 200:
        raise PreparationError("history_depth must be between 0 and 200")

    # `-z` returns NUL-terminated, unquoted paths (immune to C-quoting of
    # non-ASCII/special characters).
    paths = [p for p in
             _git(repo, "ls-tree", "-r", "--name-only", "-z", resolved).split("\0")
             if p]
    attempts: list[dict] = []
    candidates: list[str] = []
    status = "SEARCH_INCOMPLETE"

    if source_path:
        found = source_path in paths
        attempts.append({"strategy": "exact_path", "query": source_path, "matches": [source_path] if found else []})
        if found:
            candidates, status = [source_path], "TARGET_FOUND_EXACT_PATH"
        else:
            # An explicit path is a precise operator claim: a miss is a hard
            # failure, never a silent fallback to fuzzier search strategies.
            status = "SOURCE_PATH_NOT_FOUND"
            _write_failure(output, status=status, repo=repo, ref=resolved,
                           function=function, attempts=attempts)
            raise PreparationError(
                f"{status}: --source-path {source_path!r} is not present at "
                f"{resolved}; not falling back to filename/function search"
            )

    if not candidates and filename:
        name = filename
        matches = [p for p in paths if PurePosixPath(p).name == name]
        attempts.append({"strategy": "filename", "query": name, "matches": matches})
        if len(matches) == 1:
            candidates, status = matches, "TARGET_FOUND_FILENAME"
        elif len(matches) > 1:
            candidates, status = matches, "AMBIGUOUS_TARGET"

    if not candidates:
        matches = _grep_paths(repo, resolved, function)
        attempts.append({"strategy": "function", "query": function, "matches": matches})
        if len(matches) == 1:
            candidates, status = matches, "TARGET_FOUND_FUNCTION"
        elif len(matches) > 1:
            candidates, status = matches, "AMBIGUOUS_TARGET"

    history_hits: list[dict] = []
    if not candidates and history_depth:
        commits = _git(repo, "rev-list", f"--max-count={history_depth}", resolved).splitlines()
        for commit in commits:
            hits = _grep_paths(repo, commit, function)
            if hits:
                history_hits.append({"commit": commit, "matches": sorted(set(hits))})
        attempts.append({"strategy": "limited_history_function", "query": function,
                         "commits_checked": len(commits), "hits": history_hits})

    if not candidates:
        status = "FUNCTION_ABSENT_REPOSITORY_SEARCH"
        _write_failure(output.resolve(), status=status, repo=repo, ref=resolved,
                       function=function, attempts=attempts)
        raise PreparationError(
            f"{status}: no current-tree target found; history hits={len(history_hits)}"
        )
    if len(candidates) != 1:
        _write_failure(output.resolve(), status=status, repo=repo, ref=resolved,
                       function=function, attempts=attempts)
        raise PreparationError(f"{status}: candidates={candidates}; provide --source-path")

    selected = candidates[0]
    if PurePosixPath(selected).suffix.lower() != ".c":
        raise PreparationError(f"TARGET_INVALID: selected target is not a C file: {selected}")
    object_type = _git(repo, "cat-file", "-t", f"{resolved}:{selected}").strip()
    tree_entry = _git(repo, "ls-tree", resolved, "--", selected).split(maxsplit=3)
    mode = tree_entry[0] if tree_entry else ""
    if object_type != "blob" or mode not in {"100644", "100755"}:
        raise PreparationError(
            f"TARGET_INVALID: selected target is not a regular Git blob: "
            f"{selected} ({mode} {object_type})"
        )
    data = _blob(repo, resolved, selected)
    target_dir = output / "downstream" / target_id
    pre_dir, post_dir = output / "upstream" / "pre", output / "upstream" / "post"
    target_dir.mkdir(parents=True, exist_ok=True)
    pre_dir.mkdir(parents=True, exist_ok=True)
    post_dir.mkdir(parents=True, exist_ok=True)
    target_file = target_dir / PurePosixPath(selected).name
    target_file.write_bytes(data)
    pre_file, post_file = pre_dir / upstream_pre.name, post_dir / upstream_post.name
    shutil.copyfile(upstream_pre, pre_file)
    shutil.copyfile(upstream_post, post_file)

    manifest = {
        "schema_version": "0.2",
        "patch": {"id": patch_id, "function": function, "file": selected},
        "upstream": {"pre": str(pre_file.relative_to(output)),
                     "post": str(post_file.relative_to(output))},
        "vendors": [{"id": target_id, "path": str(target_dir.relative_to(output)),
                     "repo": repo_url or str(repo), "ref": resolved,
                     "source_path": selected}],
    }
    manifest_path = output / "manifest.yaml"
    manifest_path.write_text(yaml.safe_dump(manifest, sort_keys=False))
    lock = {
        "schema_version": "1.0", "input_kind": "authentic",
        "discovery_status": status, "requested_ref": ref, "resolved_ref": resolved,
        "repository": {"local_path": str(repo), "url": repo_url},
        "function": function, "source_path": selected,
        "source_sha256": _sha256(data), "extraction_method": "git show <commit>:<path>",
        "search_attempts": attempts,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "manifest": manifest_path.name,
    }
    (output / "preparation-lock.json").write_text(json.dumps(lock, indent=2) + "\n")
    return lock


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="tianoshield-prepare-local",
        description="Read-only preparation from an existing local Git repository; never clones or fetches.")
    p.add_argument("--repo", type=Path, required=True)
    p.add_argument("--ref", required=True, help="full 40-character commit SHA")
    p.add_argument("--function", required=True)
    p.add_argument("--source-path",
        help="exact repo-relative path; if given and absent at the pinned "
             "commit, preparation fails (no filename/function fallback)")
    p.add_argument("--filename")
    p.add_argument("--upstream-pre", type=Path, required=True)
    p.add_argument("--upstream-post", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--target-id", required=True)
    p.add_argument("--patch-id", required=True)
    p.add_argument("--repo-url")
    p.add_argument("--history-depth", type=int, default=20)
    a = p.parse_args(argv)
    try:
        lock = prepare_local_repository(**vars(a))
        print(json.dumps(lock, indent=2))
        return 0
    except (PreparationError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
