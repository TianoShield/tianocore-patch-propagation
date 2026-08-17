#!/usr/bin/env -S uv run --quiet python
"""Verify every prepared authentic target against its pinned source Git blob.

For each preparation record this verifier re-resolves
``repository URL + 40-character resolved ref + source path`` to the source
Git blob object and re-fetches and byte-verifies the committed prepared file
against it. Immutable object access is hash-verified end to end: the commit,
every tree on the source path, and the final blob are read as raw objects
(``git cat-file``) and re-hashed against their object ids, with replacement
objects disabled. Each record also requires three-way source-hash agreement:
``recorded_source_sha256 == sha256(fetched blob) == sha256(prepared file)``.
It emits a deterministic, repository-relative verification ledger that
downstream tooling (the target-lineage audit) joins ``git_blob_sha`` from.

Source repositories are fetched read-only into a local cache of bare
repositories (never checked out, never modified). The cache location is
never embedded in the ledger. Running this verifier to completion for all
prepared targets is a required release/review gate; it is the
acquisition/source-verification portion of the reproduction workflow.

Usage:
    uv run python scripts/verify-prepared-target-blobs.py \
        [--cache-dir out/blob-verification-cache] [--output PATH]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[1]
PREPARATION_ROOT = (
    REPO_ROOT
    / "experiments/candidate-discovery/2026-07-downstream-candidates/preparation"
)
DEFAULT_OUTPUT = (
    REPO_ROOT
    / "experiments/candidate-discovery/2026-07-downstream-candidates"
    / "blob-verification.json"
)
DEFAULT_CACHE_DIR = REPO_ROOT / "out/blob-verification-cache"
GENERATED_BY = "scripts/verify-prepared-target-blobs.py"

FULL_SHA_PATTERN = re.compile(r"[0-9a-f]{40}")
SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")
GITHUB_URL_PATTERN = re.compile(
    r"^https://github\.com/(?P<slug>[A-Za-z0-9._-]+/[A-Za-z0-9._-]+?)(\.git)?/?$"
)

# Fetch strategies from cheapest to most compatible. Partial/shallow fetches
# keep remote-repository transfer small; the plain fallbacks support Git
# servers (and local test fixtures) that do not allow filters or SHA wants.
FETCH_ATTEMPTS = (
    ["--no-tags", "--filter=blob:none", "--depth", "1", "origin", "{sha}"],
    ["--no-tags", "--depth", "1", "origin", "{sha}"],
    ["--no-tags", "origin", "{sha}"],
    ["--no-tags", "origin"],
)


class BlobVerificationError(ValueError):
    """Raised when a prepared target cannot be verified against its source."""


def _git(repo_dir: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    process = subprocess.run(
        ["git", "-C", str(repo_dir), *args],
        capture_output=True,
        env={
            **os.environ,
            "GIT_TERMINAL_PROMPT": "0",
            # Replacement objects (refs/replace/*) can transparently swap one
            # object's content for another without changing the requested
            # OID; never honor them while verifying provenance.
            "GIT_NO_REPLACE_OBJECTS": "1",
        },
    )
    if check and process.returncode != 0:
        raise BlobVerificationError(
            f"git {' '.join(args[:2])} failed in cache repository: "
            f"{process.stderr.decode('utf-8', 'replace').strip()}"
        )
    return process


def _repo_slug(url: str) -> str:
    match = GITHUB_URL_PATTERN.match(url)
    return match.group("slug") if match else url


def _cache_repo_dir(cache_dir: Path, url: str) -> Path:
    digest = hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]
    basename = re.sub(r"[^A-Za-z0-9._-]+", "-", url.rsplit("/", 1)[-1]) or "repo"
    return cache_dir / f"{basename}-{digest}.git"


def _reject_replace_refs(repo_dir: Path) -> None:
    """Fail hard if the cache repository carries Git replacement refs.

    ``GIT_NO_REPLACE_OBJECTS=1`` already disables them for every subprocess;
    their mere presence in a verification cache indicates tampering, so the
    cache is rejected outright rather than silently ignored.
    """
    refs = _git(
        repo_dir, "for-each-ref", "--format=%(refname)", "refs/replace/"
    ).stdout.decode("utf-8", "replace").strip()
    if refs:
        raise BlobVerificationError(
            f"cache repository contains Git replacement refs ({refs.splitlines()[0]}"
            "...); refusing to verify against a potentially poisoned cache"
        )


def _ensure_commit(cache_dir: Path, url: str, sha: str) -> Path:
    """Return a bare cache repository that contains *sha*, fetching if needed.

    A pre-existing cache is only trusted after its ``origin`` remote matches
    the requested repository URL and it carries no replacement refs. Commit
    presence alone is never trusted as content authenticity: every object on
    the commit→tree→blob path is hash-verified again in ``_source_blob`` on
    every run.
    """
    repo_dir = _cache_repo_dir(cache_dir, url)
    if not repo_dir.exists():
        repo_dir.mkdir(parents=True)
        _git(repo_dir, "init", "--bare", "--quiet", ".")
        _git(repo_dir, "remote", "add", "origin", url)
    else:
        recorded = _git(repo_dir, "remote", "get-url", "origin", check=False)
        recorded_url = recorded.stdout.decode("utf-8", "replace").strip()
        if recorded.returncode != 0 or recorded_url != url:
            raise BlobVerificationError(
                f"cache repository origin {recorded_url!r} does not match the "
                f"requested repository {url!r}; refusing to reuse the cache"
            )
    _reject_replace_refs(repo_dir)

    def commit_present() -> bool:
        return (
            _git(repo_dir, "cat-file", "-e", f"{sha}^{{commit}}", check=False)
            .returncode
            == 0
        )

    if commit_present():
        return repo_dir
    for attempt in FETCH_ATTEMPTS:
        argv = ["fetch", *[part.format(sha=sha) for part in attempt]]
        if _git(repo_dir, *argv, check=False).returncode == 0 and commit_present():
            _reject_replace_refs(repo_dir)
            return repo_dir
    raise BlobVerificationError(
        f"commit {sha} could not be fetched from {url}; the resolved ref may be "
        "wrong or the remote is unreachable"
    )


def _validated_source_path(value: Any, context: str) -> str:
    if not isinstance(value, str) or not value:
        raise BlobVerificationError(f"{context}: source_path must be a string")
    path = Path(value)
    if path.is_absolute() or ".." in path.parts:
        raise BlobVerificationError(
            f"{context}: source_path must be repository-relative without "
            f"traversal: {value!r}"
        )
    return path.as_posix()


def _validated_ref(value: Any, context: str) -> str:
    if not isinstance(value, str) or not FULL_SHA_PATTERN.fullmatch(value):
        raise BlobVerificationError(
            f"{context}: resolved_ref must be a full 40-character lowercase "
            f"commit SHA, got {value!r}"
        )
    return value


def _prepared_file(repo_root: Path, value: Any, context: str) -> Path:
    if not isinstance(value, str) or not value:
        raise BlobVerificationError(f"{context}: prepared_path must be a string")
    relative = Path(value)
    if relative.is_absolute():
        raise BlobVerificationError(
            f"{context}: prepared_path must be repository-relative: {value!r}"
        )
    resolved = (repo_root / relative).resolve()
    try:
        resolved.relative_to(repo_root.resolve())
    except ValueError as exc:
        raise BlobVerificationError(
            f"{context}: prepared_path escapes the repository: {value!r}"
        ) from exc
    if not resolved.is_file():
        raise BlobVerificationError(
            f"{context}: prepared target does not exist: {value!r}"
        )
    return resolved


REGULAR_FILE_TREE_MODES = {b"100644", b"100755"}
DIRECTORY_TREE_MODE = b"40000"


def _cat_verified_object(
    repo_dir: Path, object_type: str, oid: str, context: str
) -> bytes:
    """Read a raw Git object and verify its bytes hash back to *oid*.

    This is what makes an already-present cache object trustworthy: content
    is only accepted if it reproduces the requested SHA-1 object id.
    """
    if not FULL_SHA_PATTERN.fullmatch(oid):
        raise BlobVerificationError(
            f"{context}: unsupported object id {oid!r}; only 40-character "
            "SHA-1 object ids are supported"
        )
    body = _git(repo_dir, "cat-file", object_type, oid).stdout
    computed = hashlib.sha1(
        b"%s %d\0" % (object_type.encode("ascii"), len(body)) + body
    ).hexdigest()
    if computed != oid:
        raise BlobVerificationError(
            f"{context}: {object_type} object {oid} fails hash verification "
            f"(bytes hash to {computed}); the cache may be corrupted or "
            "poisoned"
        )
    return body


def _tree_entry(tree_body: bytes, name: bytes) -> tuple[bytes, str] | None:
    """Return (mode, hex OID) for *name* in a raw tree object, if present."""
    offset = 0
    while offset < len(tree_body):
        space = tree_body.index(b" ", offset)
        nul = tree_body.index(b"\0", space)
        entry_oid_end = nul + 21
        if tree_body[space + 1:nul] == name:
            return tree_body[offset:space], tree_body[nul + 1:entry_oid_end].hex()
        offset = entry_oid_end
    return None


def _source_blob(repo_dir: Path, sha: str, source_path: str, context: str) -> tuple[str, bytes]:
    """Resolve and read the pinned source blob, returning (blob OID, bytes).

    The commit, every tree on the path, and the final blob are read as raw
    objects and re-hashed, so a cache object whose content does not match its
    object id is rejected instead of trusted.
    """
    commit_body = _cat_verified_object(repo_dir, "commit", sha, context)
    first_line = commit_body.split(b"\n", 1)[0]
    if not first_line.startswith(b"tree "):
        raise BlobVerificationError(
            f"{context}: commit {sha} has no leading tree header"
        )
    current_oid = first_line[5:].decode("ascii", "replace").strip()

    parts = PurePosixPath(source_path).parts
    for index, part in enumerate(parts):
        tree_body = _cat_verified_object(repo_dir, "tree", current_oid, context)
        entry = _tree_entry(tree_body, part.encode("utf-8"))
        if entry is None:
            raise BlobVerificationError(
                f"{context}: source path {source_path!r} is missing at {sha}"
            )
        mode, entry_oid = entry
        if index == len(parts) - 1:
            if mode not in REGULAR_FILE_TREE_MODES:
                raise BlobVerificationError(
                    f"{context}: {source_path!r} at {sha} is not a regular "
                    f"file blob (tree mode {mode.decode('ascii', 'replace')})"
                )
            return entry_oid, _cat_verified_object(
                repo_dir, "blob", entry_oid, context
            )
        if mode != DIRECTORY_TREE_MODE:
            raise BlobVerificationError(
                f"{context}: path component {part!r} at {sha} is not a "
                "directory"
            )
        current_oid = entry_oid
    raise BlobVerificationError(f"{context}: empty source path")


def verify_targets(
    *,
    repo_root: Path = REPO_ROOT,
    preparation_root: Path = PREPARATION_ROOT,
    cache_dir: Path = DEFAULT_CACHE_DIR,
) -> list[dict[str, Any]]:
    """Verify every preparation record and return deterministic ledger records."""
    repo_root = repo_root.resolve()
    preparation_files = sorted(preparation_root.rglob("*.preparation.json"))
    if not preparation_files:
        raise BlobVerificationError(
            f"no preparation records found under {preparation_root}"
        )

    records: list[dict[str, Any]] = []
    for preparation_path in preparation_files:
        context = preparation_path.name
        preparation = json.loads(preparation_path.read_text(encoding="utf-8"))
        url = preparation.get("repository", {}).get("url")
        if not isinstance(url, str) or not url:
            raise BlobVerificationError(f"{context}: repository.url is required")
        sha = _validated_ref(preparation.get("resolved_ref"), context)
        source_path = _validated_source_path(preparation.get("source_path"), context)
        recorded_source_sha256 = preparation.get("source_sha256")
        if not isinstance(recorded_source_sha256, str) or not SHA256_PATTERN.fullmatch(
            recorded_source_sha256
        ):
            raise BlobVerificationError(
                f"{context}: source_sha256 must be a 64-character lowercase "
                f"hexadecimal digest, got {recorded_source_sha256!r}"
            )
        prepared_file = _prepared_file(
            repo_root, preparation.get("prepared_path"), context
        )

        repo_dir = _ensure_commit(cache_dir, url, sha)
        blob_oid, blob_bytes = _source_blob(repo_dir, sha, source_path, context)
        prepared_bytes = prepared_file.read_bytes()
        blob_sha256 = hashlib.sha256(blob_bytes).hexdigest()
        prepared_sha256 = hashlib.sha256(prepared_bytes).hexdigest()

        records.append(
            {
                "byte_match": blob_bytes == prepared_bytes,
                "candidate_id": preparation.get("candidate_id"),
                "cve": preparation.get("cve"),
                "function": preparation.get("function"),
                "git_blob_sha": blob_oid,
                "prepared_path": Path(preparation["prepared_path"]).as_posix(),
                "prepared_sha256": prepared_sha256,
                "recorded_source_sha256": recorded_source_sha256,
                "repo_slug": _repo_slug(url),
                "repository_url": url,
                "resolved_ref": sha,
                "source_path": source_path,
                "source_sha256": blob_sha256,
                # Three-way agreement: the hash recorded at extraction time,
                # the hash of the freshly fetched Git blob, and the hash of
                # the committed prepared file must all be equal.
                "three_way_match": (
                    recorded_source_sha256 == blob_sha256 == prepared_sha256
                ),
                "target_id": prepared_file.parent.name,
            }
        )

    keys = [(record["cve"], record["target_id"]) for record in records]
    duplicates = sorted({key for key in keys if keys.count(key) > 1})
    if duplicates:
        raise BlobVerificationError(
            f"non-unique (cve, target_id) preparation records: {duplicates}"
        )
    return sorted(records, key=lambda record: (record["cve"], record["target_id"]))


def failed_records(records: list[dict[str, Any]]) -> list[str]:
    return [
        f"{record['cve']}/{record['target_id']}"
        for record in records
        if not (record["byte_match"] and record["three_way_match"])
    ]


def write_ledger(
    output_path: Path,
    records: list[dict[str, Any]],
) -> None:
    """Publish the ledger; refuses when any record fails verification.

    A ledger is only ever written when every record satisfies both the
    byte-for-byte comparison and the three-way source-hash agreement
    (recorded == fetched blob == prepared file), so a published ledger can
    never look successful while hiding a mismatch.
    """
    failures = failed_records(records)
    if failures:
        raise BlobVerificationError(
            "refusing to publish ledger: "
            f"{len(failures)} record(s) fail byte or three-way source-hash "
            f"agreement: {', '.join(failures)}"
        )
    payload = {
        "generated_by": GENERATED_BY,
        "records": records,
        "verified_record_count": len(records),
        "all_byte_match": True,
        "all_three_way_match": True,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR)
    parser.add_argument("--preparation-root", type=Path, default=PREPARATION_ROOT)
    args = parser.parse_args(argv)

    try:
        records = verify_targets(
            preparation_root=args.preparation_root,
            cache_dir=args.cache_dir,
        )
        write_ledger(args.output, records)
    except BlobVerificationError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(
        f"verified {len(records)} prepared targets against pinned git blobs; "
        "all byte comparisons and three-way source-hash agreements passed"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
