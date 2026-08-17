"""Unit contract for the normalized results comparator."""

from __future__ import annotations

from copy import deepcopy
import importlib.util
import json
from pathlib import Path

from conftest import REPO_ROOT


SCRIPT = REPO_ROOT / "scripts/compare-normalized-results.py"


def _load():
    spec = importlib.util.spec_from_file_location("compare_normalized_results", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


COMPARATOR = _load()


def payload(**overrides):
    value = {
        "mode": "benchmark-timing",
        "generated_at": "2026-07-15T00:00:00Z",
        "repo_commit": "a" * 40,
        "manifest_count": 1,
        "results": [
            {
                "slug": "stage2-downstream-benchmark-pixiefail",
                "targets": [
                    {"id": "worproject-sdmmc-dev", "verdict": "VULNERABLE"},
                ],
                "expected_exit_code": 0,
                "analyzer_timing": {"median_ms": 74.83, "repeats": 11},
                "cli_timing": {"wall_clock_s": 0.125, "exit_code": 0},
            }
        ],
        "scored_targets": [{"target_id": "worproject-sdmmc-dev",
                            "cve": "CVE-2023-45234",
                            "verdict": "VULNERABLE", "outcome": "correct"}],
        "benchmark_metrics": {"confidently_wrong": 0},
        "verification": {"expectation_failures": [],
                         "cli_exit_mismatches": []},
    }
    value.update(overrides)
    return value


def _write(tmp_path: Path, name: str, value: dict) -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def test_volatile_only_differences_compare_identical(tmp_path):
    first = payload()
    second = deepcopy(first)
    second["generated_at"] = "2026-07-16T09:30:00Z"
    second["repo_commit"] = "b" * 40
    second["results"][0]["analyzer_timing"] = {"median_ms": 91.02, "repeats": 11}
    second["results"][0]["cli_timing"]["wall_clock_s"] = 0.301

    differences = COMPARATOR.compare_files(
        _write(tmp_path, "first.json", first),
        _write(tmp_path, "second.json", second),
    )

    assert differences == []


def test_deterministic_run_compares_identical_to_timing_run(tmp_path):
    timing_run = payload()
    deterministic_run = deepcopy(timing_run)
    del deterministic_run["generated_at"]
    deterministic_run["mode"] = "deterministic"
    deterministic_run["results"][0]["analyzer_timing"] = None
    deterministic_run["results"][0]["cli_timing"] = {"exit_code": 0}

    differences = COMPARATOR.compare_files(
        _write(tmp_path, "timing.json", timing_run),
        _write(tmp_path, "deterministic.json", deterministic_run),
    )

    # The two modes intentionally differ in their mode marker and in the
    # normalized-away shape of analyzer_timing (None vs removed); everything
    # scientific must be identical.
    assert all("mode" in d or "analyzer_timing" in d for d in differences)
    assert not [d for d in differences
                if "verdict" in d or "exit_code" in d or "metrics" in d]


def test_nonvolatile_verdict_difference_is_reported_with_path(tmp_path):
    first = payload()
    second = deepcopy(first)
    second["results"][0]["targets"][0]["verdict"] = "ALREADY_PATCHED"
    second["scored_targets"][0]["verdict"] = "ALREADY_PATCHED"

    differences = COMPARATOR.compare_files(
        _write(tmp_path, "first.json", first),
        _write(tmp_path, "second.json", second),
    )

    assert len(differences) == 2
    assert any(
        "$.results.stage2-downstream-benchmark-pixiefail.targets"
        ".worproject-sdmmc-dev.verdict" in d
        for d in differences
    )
    assert any(
        "$.scored_targets.CVE-2023-45234/worproject-sdmmc-dev.verdict" in d
        for d in differences
    )


def test_cli_exit_code_is_scientific_and_compared(tmp_path):
    first = payload()
    second = deepcopy(first)
    second["results"][0]["cli_timing"]["exit_code"] = 1

    differences = COMPARATOR.compare_files(
        _write(tmp_path, "first.json", first),
        _write(tmp_path, "second.json", second),
    )

    assert any("exit_code" in d for d in differences)


def test_missing_scored_target_is_reported(tmp_path):
    first = payload()
    second = deepcopy(first)
    second["scored_targets"] = []

    differences = COMPARATOR.compare_files(
        _write(tmp_path, "first.json", first),
        _write(tmp_path, "second.json", second),
    )

    assert any(
        "scored_targets" in d and "only in first file" in d for d in differences
    )


def test_reordered_identity_lists_compare_identical(tmp_path):
    first = payload()
    first["results"].append(
        {
            "slug": "stage2-downstream-benchmark-hashpe",
            "targets": [
                {"id": "dasharo-main", "verdict": "VULNERABLE"},
                {"id": "system76-vendor", "verdict": "VULNERABLE"},
            ],
            "expected_exit_code": 0,
            "analyzer_timing": None,
            "cli_timing": {"exit_code": 0},
        }
    )
    second = deepcopy(first)
    second["results"].reverse()
    second["results"][0]["targets"].reverse()

    differences = COMPARATOR.compare_files(
        _write(tmp_path, "first.json", first),
        _write(tmp_path, "second.json", second),
    )

    assert differences == []


def test_duplicate_identities_are_rejected(tmp_path):
    import pytest

    duplicated = payload()
    duplicated["scored_targets"].append(deepcopy(duplicated["scored_targets"][0]))
    path = _write(tmp_path, "dup.json", duplicated)

    with pytest.raises(COMPARATOR.ComparatorInputError, match="duplicate identity"):
        COMPARATOR.compare_files(path, path)


def test_missing_identity_field_is_rejected(tmp_path):
    import pytest

    broken = payload()
    del broken["results"][0]["slug"]
    path = _write(tmp_path, "broken.json", broken)

    with pytest.raises(COMPARATOR.ComparatorInputError, match="identity field"):
        COMPARATOR.compare_files(path, path)


def test_malformed_container_types_are_rejected():
    import pytest

    malformed = [
        [],
        {"results": {}},
        {"results": ["not-an-object"]},
        {"results": [{"slug": "case", "targets": {}}]},
        {"results": [], "scored_targets": {}},
    ]
    for value in malformed:
        with pytest.raises(COMPARATOR.ComparatorInputError):
            COMPARATOR.normalize(value)


def test_normalize_does_not_mutate_input():
    original = payload()
    snapshot = deepcopy(original)
    COMPARATOR.normalize(original)
    assert original == snapshot
