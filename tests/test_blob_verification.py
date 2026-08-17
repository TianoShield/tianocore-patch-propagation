"""Source-blob verification of prepared targets against pinned Git objects.

Uses local Git fixture repositories so the verifier's contract (blob match,
byte mismatch, wrong ref, missing path, traversal rejection, determinism,
path hygiene) is tested without network access. Live verification against
the real downstream remotes is a separate release gate run by
``scripts/verify-prepared-target-blobs.py``.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
from pathlib import Path

import pytest

from conftest import REPO_ROOT


VERIFIER_SCRIPT = REPO_ROOT / "scripts/verify-prepared-target-blobs.py"
AUDITOR_SCRIPT = REPO_ROOT / "scripts/audit-candidate-target-lineage.py"

SOURCE_PATH = "NetworkPkg/UefiPxeBcDxe/PxeBcDhcp6.c"
# CRLF line endings on purpose: prepared authentic sources preserve original
# bytes, and verification must be byte-exact, not text-normalized.
SOURCE_BYTES = (
    b"int PxeBcHandleDhcp6Offer(int count) {\r\n"
    b"  return count;\r\n"
    b"}\r\n"
)


def _load(script: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, script)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


VERIFIER = _load(VERIFIER_SCRIPT, "verify_prepared_target_blobs")
AUDITOR = _load(AUDITOR_SCRIPT, "candidate_target_lineage_for_blob_tests")


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


@pytest.fixture()
def source_repo(tmp_path: Path) -> tuple[Path, str, str]:
    """A local Git repository standing in for a downstream remote."""
    repo = tmp_path / "source-repo"
    (repo / Path(SOURCE_PATH).parent).mkdir(parents=True)
    subprocess.run(["git", "init", "--quiet", str(repo)], check=True)
    _git(repo, "config", "user.email", "fixture@example.invalid")
    _git(repo, "config", "user.name", "Fixture")
    _git(repo, "config", "core.autocrlf", "false")
    (repo / SOURCE_PATH).write_bytes(SOURCE_BYTES)
    _git(repo, "add", ".")
    _git(repo, "commit", "--quiet", "-m", "add source")
    commit = _git(repo, "rev-parse", "HEAD")
    blob_oid = _git(repo, "rev-parse", f"{commit}:{SOURCE_PATH}")
    return repo, commit, blob_oid


def _write_preparation(
    repo_root: Path,
    *,
    url: str,
    resolved_ref: str,
    source_path: str = SOURCE_PATH,
    prepared_bytes: bytes = SOURCE_BYTES,
    target_id: str = "fixture-target",
) -> Path:
    prepared_path = (
        Path("mock-supply-chain/stage2-downstream-benchmark/pixiefail/downstream")
        / target_id
        / "PxeBcDhcp6.c"
    )
    absolute_prepared = repo_root / prepared_path
    absolute_prepared.parent.mkdir(parents=True, exist_ok=True)
    absolute_prepared.write_bytes(prepared_bytes)

    preparation_root = repo_root / "preparation"
    record_path = preparation_root / "pixiefail" / f"{target_id}.preparation.json"
    record_path.parent.mkdir(parents=True, exist_ok=True)
    record_path.write_text(
        json.dumps(
            {
                "candidate_id": target_id,
                "cve": "CVE-2023-45234",
                "function": "PxeBcHandleDhcp6Offer",
                "prepared_path": prepared_path.as_posix(),
                "repository": {"url": url},
                "resolved_ref": resolved_ref,
                "source_path": source_path,
                "source_sha256": hashlib.sha256(prepared_bytes).hexdigest(),
            }
        ),
        encoding="utf-8",
    )
    return preparation_root


def _verify(repo_root: Path, preparation_root: Path, cache_dir: Path):
    return VERIFIER.verify_targets(
        repo_root=repo_root,
        preparation_root=preparation_root,
        cache_dir=cache_dir,
    )


def test_matching_blob_verifies_byte_for_byte(tmp_path, source_repo):
    repo, commit, blob_oid = source_repo
    preparation_root = _write_preparation(
        tmp_path, url=str(repo), resolved_ref=commit
    )

    (record,) = _verify(tmp_path, preparation_root, tmp_path / "cache")

    assert record["byte_match"] is True
    assert record["git_blob_sha"] == blob_oid
    assert record["resolved_ref"] == commit
    assert record["source_sha256"] == hashlib.sha256(SOURCE_BYTES).hexdigest()
    assert record["prepared_sha256"] == record["source_sha256"]
    assert record["source_path"] == SOURCE_PATH
    assert record["target_id"] == "fixture-target"


def test_byte_mismatch_is_reported_and_blocks_ledger_publication(
    tmp_path, source_repo
):
    repo, commit, _ = source_repo
    tampered = SOURCE_BYTES.replace(b"return count;", b"return 0;")
    preparation_root = _write_preparation(
        tmp_path, url=str(repo), resolved_ref=commit, prepared_bytes=tampered
    )

    (record,) = _verify(tmp_path, preparation_root, tmp_path / "cache")

    assert record["byte_match"] is False
    assert record["three_way_match"] is False
    assert record["prepared_sha256"] != record["source_sha256"]
    with pytest.raises(VERIFIER.BlobVerificationError, match="refusing to publish"):
        VERIFIER.write_ledger(tmp_path / "ledger.json", [record])
    assert not (tmp_path / "ledger.json").exists()


def test_wrong_ref_fails(tmp_path, source_repo):
    repo, _, _ = source_repo
    missing_commit = "d" * 40
    preparation_root = _write_preparation(
        tmp_path, url=str(repo), resolved_ref=missing_commit
    )

    with pytest.raises(VERIFIER.BlobVerificationError, match="could not be fetched"):
        _verify(tmp_path, preparation_root, tmp_path / "cache")


def test_non_40_character_ref_is_rejected(tmp_path, source_repo):
    repo, commit, _ = source_repo
    preparation_root = _write_preparation(
        tmp_path, url=str(repo), resolved_ref=commit[:12]
    )

    with pytest.raises(VERIFIER.BlobVerificationError, match="40-character"):
        _verify(tmp_path, preparation_root, tmp_path / "cache")


def test_missing_source_path_fails(tmp_path, source_repo):
    repo, commit, _ = source_repo
    preparation_root = _write_preparation(
        tmp_path,
        url=str(repo),
        resolved_ref=commit,
        source_path="NetworkPkg/DoesNotExist.c",
    )

    with pytest.raises(VERIFIER.BlobVerificationError, match="missing at"):
        _verify(tmp_path, preparation_root, tmp_path / "cache")


def test_stale_recorded_source_sha256_fails_three_way_agreement(
    tmp_path, source_repo
):
    """recorded_source_sha256 must equal both the fetched blob hash and the
    prepared-file hash; a stale record fails even when the bytes match."""
    repo, commit, _ = source_repo
    preparation_root = _write_preparation(tmp_path, url=str(repo), resolved_ref=commit)
    record_path = preparation_root / "pixiefail" / "fixture-target.preparation.json"
    preparation = json.loads(record_path.read_text(encoding="utf-8"))
    preparation["source_sha256"] = "0" * 64
    record_path.write_text(json.dumps(preparation), encoding="utf-8")

    (record,) = _verify(tmp_path, preparation_root, tmp_path / "cache")

    assert record["byte_match"] is True
    assert record["three_way_match"] is False
    with pytest.raises(VERIFIER.BlobVerificationError, match="three-way"):
        VERIFIER.write_ledger(tmp_path / "ledger.json", [record])


def test_tampered_prepared_file_with_matching_recorded_hash_still_fails(
    tmp_path, source_repo
):
    """A recorded hash updated to match a tampered prepared file must still
    fail because the fetched blob hash disagrees."""
    repo, commit, _ = source_repo
    tampered = SOURCE_BYTES.replace(b"return count;", b"return 0;")
    preparation_root = _write_preparation(
        tmp_path, url=str(repo), resolved_ref=commit, prepared_bytes=tampered
    )

    (record,) = _verify(tmp_path, preparation_root, tmp_path / "cache")

    assert record["recorded_source_sha256"] == record["prepared_sha256"]
    assert record["three_way_match"] is False


@pytest.mark.parametrize("bad_digest", ["abc123", "G" * 64, ""])
def test_malformed_recorded_source_sha256_is_rejected(
    tmp_path, source_repo, bad_digest
):
    repo, commit, _ = source_repo
    preparation_root = _write_preparation(tmp_path, url=str(repo), resolved_ref=commit)
    record_path = preparation_root / "pixiefail" / "fixture-target.preparation.json"
    preparation = json.loads(record_path.read_text(encoding="utf-8"))
    preparation["source_sha256"] = bad_digest
    record_path.write_text(json.dumps(preparation), encoding="utf-8")

    with pytest.raises(VERIFIER.BlobVerificationError, match="64-character"):
        _verify(tmp_path, preparation_root, tmp_path / "cache")


def test_cache_with_mismatched_origin_is_rejected(tmp_path, source_repo):
    repo, commit, _ = source_repo
    preparation_root = _write_preparation(tmp_path, url=str(repo), resolved_ref=commit)
    cache_dir = tmp_path / "cache"
    poisoned = VERIFIER._cache_repo_dir(cache_dir, str(repo))
    poisoned.mkdir(parents=True)
    subprocess.run(["git", "init", "--bare", "--quiet", str(poisoned)], check=True)
    _git(poisoned, "remote", "add", "origin", "https://example.invalid/other/repo")

    with pytest.raises(VERIFIER.BlobVerificationError, match="origin"):
        _verify(tmp_path, preparation_root, cache_dir)


def test_cache_with_replacement_refs_is_rejected(tmp_path, source_repo):
    """Git replace refs can silently swap object content; a cache carrying
    any refs/replace/* entry is rejected as potentially poisoned."""
    repo, commit, blob_oid = source_repo
    preparation_root = _write_preparation(tmp_path, url=str(repo), resolved_ref=commit)
    cache_dir = tmp_path / "cache"
    (record,) = _verify(tmp_path, preparation_root, cache_dir)
    assert record["byte_match"] is True

    cache_repo = VERIFIER._cache_repo_dir(cache_dir, str(repo))
    evil_oid = subprocess.run(
        ["git", "-C", str(cache_repo), "hash-object", "-w", "--stdin"],
        input=b"int PxeBcHandleDhcp6Offer(int count) { return 0; }\n",
        check=True,
        capture_output=True,
    ).stdout.decode("ascii").strip()
    _git(cache_repo, "update-ref", f"refs/replace/{blob_oid}", evil_oid)

    with pytest.raises(VERIFIER.BlobVerificationError, match="replacement refs"):
        _verify(tmp_path, preparation_root, cache_dir)


def test_git_subprocesses_disable_replacement_objects(tmp_path, monkeypatch):
    captured_envs = []
    real_run = subprocess.run

    def recording_run(argv, **kwargs):
        captured_envs.append(kwargs.get("env") or {})
        return real_run(argv, **kwargs)

    monkeypatch.setattr(VERIFIER.subprocess, "run", recording_run)
    VERIFIER._git(tmp_path, "version")

    assert captured_envs
    assert all(env.get("GIT_NO_REPLACE_OBJECTS") == "1" for env in captured_envs)


def test_source_path_traversal_is_rejected(tmp_path, source_repo):
    repo, commit, _ = source_repo
    preparation_root = _write_preparation(
        tmp_path,
        url=str(repo),
        resolved_ref=commit,
        source_path="../outside/PxeBcDhcp6.c",
    )

    with pytest.raises(VERIFIER.BlobVerificationError, match="repository-relative"):
        _verify(tmp_path, preparation_root, tmp_path / "cache")


def test_ledger_output_is_deterministic_and_free_of_local_paths(
    tmp_path, source_repo
):
    repo, commit, _ = source_repo
    # The fixture "remote" URL is a local path, so exempt only that recorded
    # provenance field when checking that nothing else embeds local paths.
    preparation_root = _write_preparation(tmp_path, url=str(repo), resolved_ref=commit)

    first_path = tmp_path / "first.json"
    second_path = tmp_path / "second.json"
    for output, cache in ((first_path, "cache-a"), (second_path, "cache-b")):
        records = _verify(tmp_path, preparation_root, tmp_path / cache)
        VERIFIER.write_ledger(output, records)

    assert first_path.read_bytes() == second_path.read_bytes()
    payload = json.loads(first_path.read_text(encoding="utf-8"))
    assert payload["all_byte_match"] is True
    assert payload["verified_record_count"] == 1
    for record in payload["records"]:
        for field, value in record.items():
            # The fixture remote is a local directory, so its URL (and the
            # slug derived from it) legitimately embed tmp_path here; with a
            # real https remote these fields carry no local path.
            if field in {"repository_url", "repo_slug"}:
                continue
            assert str(tmp_path) not in str(value), field
            assert "cache" not in str(value), field


def test_audit_joins_non_null_blob_sha_from_ledger(tmp_path, source_repo):
    repo, commit, blob_oid = source_repo
    preparation_root = _write_preparation(tmp_path, url=str(repo), resolved_ref=commit)
    records = _verify(tmp_path, preparation_root, tmp_path / "cache")
    ledger_path = tmp_path / "blob-verification.json"
    VERIFIER.write_ledger(ledger_path, records)

    loaded = AUDITOR._load_blob_ledger(ledger_path)

    assert loaded is not None
    assert loaded[("CVE-2023-45234", "fixture-target")]["git_blob_sha"] == blob_oid


COMMITTED_LEDGER = (
    REPO_ROOT
    / "experiments/candidate-discovery/2026-07-downstream-candidates"
    / "blob-verification.json"
)
COMMITTED_LINEAGE = (
    REPO_ROOT
    / "experiments/candidate-discovery/2026-07-downstream-candidates"
    / "target-lineage.json"
)


def test_committed_ledger_verifies_all_20_targets_release_gate():
    """Release gate: every prepared target has a live-verified source blob."""
    ledger = json.loads(COMMITTED_LEDGER.read_text(encoding="utf-8"))
    records = ledger["records"]
    assert ledger["verified_record_count"] == 20
    assert len(records) == 20
    assert ledger["all_byte_match"] is True
    assert ledger["all_three_way_match"] is True
    for record in records:
        assert record["byte_match"] is True
        assert record["three_way_match"] is True
        assert record["git_blob_sha"], record["target_id"]
        assert len(record["git_blob_sha"]) == 40
        assert record["source_sha256"] == record["prepared_sha256"]
        assert record["source_sha256"] == record["recorded_source_sha256"]
        assert len(record["resolved_ref"]) == 40
        assert record["repository_url"].startswith("https://github.com/")
        serialized = json.dumps(record)
        assert "/Users/" not in serialized
        assert "/private/tmp" not in serialized


def test_committed_lineage_blob_shas_join_the_ledger():
    ledger = json.loads(COMMITTED_LEDGER.read_text(encoding="utf-8"))
    lineage = json.loads(COMMITTED_LINEAGE.read_text(encoding="utf-8"))
    ledger_by_key = {
        (record["cve"], record["target_id"]): record
        for record in ledger["records"]
    }
    assert len(lineage["records"]) == 20
    for record in lineage["records"]:
        verified = ledger_by_key[(record["cve"], record["target_id"])]
        assert record["git_blob_sha"] == verified["git_blob_sha"]
        assert record["source_sha256"] == verified["prepared_sha256"]
        assert record["resolved_ref"] == verified["resolved_ref"]
        assert record["source_path"] == verified["source_path"]


def test_audit_refuses_ledger_with_byte_mismatch(tmp_path, source_repo):
    repo, commit, _ = source_repo
    tampered = SOURCE_BYTES.replace(b"return count;", b"return 0;")
    preparation_root = _write_preparation(
        tmp_path, url=str(repo), resolved_ref=commit, prepared_bytes=tampered
    )
    records = _verify(tmp_path, preparation_root, tmp_path / "cache")
    # write_ledger itself refuses failing records, so simulate a poisoned or
    # hand-edited ledger file to prove the audit side also refuses it.
    ledger_path = tmp_path / "blob-verification.json"
    ledger_path.write_text(
        json.dumps({"generated_by": "test", "records": records}),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="mismatch"):
        AUDITOR._load_blob_ledger(ledger_path)
