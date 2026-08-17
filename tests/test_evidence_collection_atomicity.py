"""Atomic-output contract for the GitHub candidate evidence collector.

The collector must validate the whole manifest (including candidate-id
uniqueness) before any API call, stage a complete collection in a fresh
temporary sibling directory, and only then atomically replace the
destination. A failure must preserve a previous valid destination unchanged
and leave no partial temporary output behind.
"""

from __future__ import annotations

from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from conftest import REPO_ROOT


COLLECTOR_SCRIPT = REPO_ROOT / "scripts/collect-downstream-candidate-evidence.py"
FIXED_CLOCK = lambda: datetime(2026, 7, 15, 12, 0, tzinfo=timezone.utc)  # noqa: E731

ALPHA_SHA = "a" * 40
BRAVO_SHA = "b" * 40
MERGE_BASE_SHA = "c" * 40


def _load_collector():
    spec = importlib.util.spec_from_file_location(
        "collect_downstream_candidate_evidence_atomicity",
        COLLECTOR_SCRIPT,
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


collector = _load_collector()


def _candidate(candidate_id: str, owner: str, sha: str) -> dict:
    return {
        "id": candidate_id,
        "repo": f"https://github.com/{owner}/edk2",
        "repo_slug": f"{owner}/edk2",
        "requested_ref": "main",
        "resolved_sha": sha,
        "repository_kind": "fork-network",
    }


def _manifest(tmp_path: Path, candidates: list[dict]) -> Path:
    import yaml

    manifest_path = tmp_path / "candidates.yaml"
    manifest_path.write_text(
        yaml.safe_dump({"candidates": candidates}), encoding="utf-8"
    )
    return manifest_path


def _completed(payload: dict, returncode: int = 0, stderr: str = "") -> SimpleNamespace:
    return SimpleNamespace(
        returncode=returncode, stdout=json.dumps(payload), stderr=stderr
    )


def _valid_responses(owner: str, sha: str) -> dict[str, SimpleNamespace]:
    return {
        f"/repos/tianocore/edk2/compare/master...{owner}:{sha}": _completed(
            {
                "status": "ahead",
                "ahead_by": 3,
                "behind_by": 0,
                "merge_base_commit": {"sha": MERGE_BASE_SHA},
                "html_url": f"https://github.com/tianocore/edk2/compare/{owner}",
            }
        ),
        f"/repos/{owner}/edk2/commits/{sha}": _completed(
            {
                "sha": sha,
                "html_url": f"https://github.com/{owner}/edk2/commit/{sha}",
            }
        ),
    }


def _mock_gh_api(monkeypatch, responses: dict[str, SimpleNamespace]) -> list:
    calls = []

    def fake_run(argv, **kwargs):
        assert argv[:2] == ["gh", "api"], "collector must stay read-only gh api"
        endpoint = next(arg for arg in argv if arg.startswith("/repos/"))
        calls.append(endpoint)
        return responses[endpoint]

    monkeypatch.setattr(collector.subprocess, "run", fake_run)
    return calls


def _run(manifest: Path, output: Path) -> int:
    return collector.run(manifest, output, clock=FIXED_CLOCK)


def _snapshot(directory: Path) -> dict[str, bytes]:
    return {
        str(path.relative_to(directory)): path.read_bytes()
        for path in sorted(directory.rglob("*"))
        if path.is_file()
    }


def _no_leftover_temp_dirs(parent: Path, output_name: str) -> bool:
    return not [
        entry
        for entry in parent.iterdir()
        if entry.name.startswith(f".{output_name}.")
    ]


def test_duplicate_candidate_ids_are_rejected_before_any_api_call(
    tmp_path, monkeypatch, capsys
):
    manifest = _manifest(
        tmp_path,
        [
            _candidate("twin", "alpha", ALPHA_SHA),
            _candidate("twin", "bravo", BRAVO_SHA),
        ],
    )
    output = tmp_path / "evidence"
    calls = _mock_gh_api(
        monkeypatch,
        {**_valid_responses("alpha", ALPHA_SHA), **_valid_responses("bravo", BRAVO_SHA)},
    )

    assert _run(manifest, output) == 1
    assert calls == [], "validation failure must precede all API calls"
    assert "duplicate candidate id" in capsys.readouterr().err
    assert not output.exists()
    assert _no_leftover_temp_dirs(tmp_path, "evidence")


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("resolved_sha", "abc123", "40-character"),
        ("repo_slug", "not-a-slug", "repo_slug"),
        ("repository_kind", "mirror", "repository_kind"),
    ],
)
def test_invalid_candidate_fields_fail_validation_upfront(
    tmp_path, monkeypatch, capsys, field, value, message
):
    invalid = _candidate("solo", "alpha", ALPHA_SHA)
    invalid[field] = value
    manifest = _manifest(tmp_path, [invalid])
    output = tmp_path / "evidence"
    calls = _mock_gh_api(monkeypatch, _valid_responses("alpha", ALPHA_SHA))

    assert _run(manifest, output) == 1
    assert calls == []
    assert message in capsys.readouterr().err
    assert not output.exists()


def test_successful_collection_is_deterministic(tmp_path, monkeypatch):
    manifest = _manifest(tmp_path, [_candidate("alpha-fork", "alpha", ALPHA_SHA)])
    _mock_gh_api(monkeypatch, _valid_responses("alpha", ALPHA_SHA))

    first_output = tmp_path / "first"
    second_output = tmp_path / "second"
    assert _run(manifest, first_output) == 0
    assert _run(manifest, second_output) == 0

    first = _snapshot(first_output)
    second = _snapshot(second_output)
    assert first == second
    assert "github-summary.json" in first
    assert "raw/alpha-fork-compare.json" in first
    assert "raw/alpha-fork-candidate_commit.json" in first


def test_late_candidate_failure_preserves_previous_valid_destination(
    tmp_path, monkeypatch, capsys
):
    output = tmp_path / "evidence"
    good_manifest = _manifest(tmp_path, [_candidate("alpha-fork", "alpha", ALPHA_SHA)])
    _mock_gh_api(monkeypatch, _valid_responses("alpha", ALPHA_SHA))
    assert _run(good_manifest, output) == 0
    previous = _snapshot(output)

    # Second run adds a candidate whose commit response contradicts the
    # requested SHA after the first candidate already collected successfully.
    bad_manifest = _manifest(
        tmp_path,
        [
            _candidate("alpha-fork", "alpha", ALPHA_SHA),
            _candidate("zulu-fork", "zulu", BRAVO_SHA),
        ],
    )
    bad_responses = {
        **_valid_responses("alpha", ALPHA_SHA),
        **_valid_responses("zulu", BRAVO_SHA),
    }
    bad_responses[f"/repos/zulu/edk2/commits/{BRAVO_SHA}"] = _completed(
        {
            "sha": "f" * 40,
            "html_url": "https://github.com/zulu/edk2/commit/wrong",
        }
    )
    _mock_gh_api(monkeypatch, bad_responses)

    assert _run(bad_manifest, output) == 1
    assert "zulu-fork" in capsys.readouterr().err
    assert _snapshot(output) == previous, "previous valid evidence must survive"
    assert _no_leftover_temp_dirs(tmp_path, "evidence")


def test_successful_replacement_removes_stale_raw_files(tmp_path, monkeypatch):
    output = tmp_path / "evidence"
    stale_raw = output / "raw" / "removed-candidate-compare.json"
    stale_raw.parent.mkdir(parents=True)
    stale_raw.write_text("{}", encoding="utf-8")
    (output / "github-summary.json").write_text("{}", encoding="utf-8")

    manifest = _manifest(tmp_path, [_candidate("alpha-fork", "alpha", ALPHA_SHA)])
    _mock_gh_api(monkeypatch, _valid_responses("alpha", ALPHA_SHA))

    assert _run(manifest, output) == 0
    members = set(_snapshot(output))
    assert "raw/removed-candidate-compare.json" not in members
    assert "raw/alpha-fork-compare.json" in members
    assert _no_leftover_temp_dirs(tmp_path, "evidence")


def test_failed_atomic_exchange_preserves_previous_destination(
    tmp_path, monkeypatch, capsys
):
    """If the native exchange fails, the previous tree remains in place."""
    output = tmp_path / "evidence"
    manifest = _manifest(tmp_path, [_candidate("alpha-fork", "alpha", ALPHA_SHA)])
    _mock_gh_api(monkeypatch, _valid_responses("alpha", ALPHA_SHA))
    assert _run(manifest, output) == 0
    previous = _snapshot(output)

    def failing_exchange(_staging, _output):
        raise OSError("injected atomic-exchange failure")

    monkeypatch.setattr(collector, "_atomic_exchange", failing_exchange)

    assert _run(manifest, output) == 1
    assert "failed to publish" in capsys.readouterr().err
    assert output.exists(), "previous destination must remain visible"
    assert _snapshot(output) == previous
    assert _no_leftover_temp_dirs(tmp_path, "evidence")


def test_cleanup_failure_does_not_turn_successful_exchange_into_failure(
    tmp_path, monkeypatch, capsys
):
    output = tmp_path / "evidence"
    manifest = _manifest(tmp_path, [_candidate("alpha-fork", "alpha", ALPHA_SHA)])
    _mock_gh_api(monkeypatch, _valid_responses("alpha", ALPHA_SHA))
    assert _run(manifest, output) == 0

    real_rmtree = collector.shutil.rmtree

    def failing_retired_cleanup(path, *args, **kwargs):
        if ".staging-" in Path(path).name:
            raise OSError("injected retired-tree cleanup failure")
        return real_rmtree(path, *args, **kwargs)

    monkeypatch.setattr(collector.shutil, "rmtree", failing_retired_cleanup)
    assert _run(manifest, output) == 0
    assert output.exists()
    assert "published successfully" in capsys.readouterr().err


def test_successful_publication_cleans_up_staging_and_retired_dirs(
    tmp_path, monkeypatch
):
    output = tmp_path / "evidence"
    manifest = _manifest(tmp_path, [_candidate("alpha-fork", "alpha", ALPHA_SHA)])
    _mock_gh_api(monkeypatch, _valid_responses("alpha", ALPHA_SHA))

    assert _run(manifest, output) == 0
    assert _run(manifest, output) == 0  # replacement path with retire+publish
    assert _no_leftover_temp_dirs(tmp_path, "evidence")


def test_failure_with_no_previous_destination_leaves_nothing_behind(
    tmp_path, monkeypatch
):
    manifest = _manifest(tmp_path, [_candidate("alpha-fork", "alpha", ALPHA_SHA)])
    responses = _valid_responses("alpha", ALPHA_SHA)
    responses[f"/repos/alpha/edk2/commits/{ALPHA_SHA}"] = _completed(
        {"sha": "f" * 40, "html_url": "https://github.com/alpha/edk2/commit/wrong"}
    )
    _mock_gh_api(monkeypatch, responses)
    output = tmp_path / "evidence"

    assert _run(manifest, output) == 1
    assert not output.exists()
    assert _no_leftover_temp_dirs(tmp_path, "evidence")
