"""Unit contracts for the downstream benchmark metric helpers."""

from __future__ import annotations

import importlib.util
from pathlib import Path


SCRIPT = Path(__file__).parents[1] / "scripts/run-propagation-experiments.py"
SPEC = importlib.util.spec_from_file_location("propagation_experiment_harness", SCRIPT)
assert SPEC and SPEC.loader
harness = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(harness)


def target(**overrides):
    value = {
        "target_id": "sample",
        "candidate_id": "sample-candidate",
        "repo_slug": "example/firmware",
        "cve": "CVE-TEST",
        "function": "ExampleFunction",
        "repository_kind": "standalone",
        "repository_lineage_status": "eligible",
        "stratum": "exact_or_ast_pre",
        "normalized_text_hash": "hash-sample",
        "manual_patch_state": "pre-patch",
        "verdict": "VULNERABLE",
        "confidence": "high",
        "outcome": "correct",
        "operational_class": "standard",
        "inclusion_tier": "core",
    }
    value.update(overrides)
    return value


def mu_sequence(fix_verdict="ALREADY_PATCHED", fix_outcome="correct"):
    """The pre/fix/head snapshots of the single Mu backport event."""
    return [
        target(
            target_id="mu-basecore-202302-pre",
            repo_slug="microsoft/mu_basecore",
            normalized_text_hash="hash-pre",
        ),
        target(
            target_id="mu-basecore-202302-fix",
            repo_slug="microsoft/mu_basecore",
            stratum="exact_or_ast_post",
            normalized_text_hash="hash-post",
            manual_patch_state="patched-equivalent",
            verdict=fix_verdict,
            outcome=fix_outcome,
        ),
        target(
            target_id="mu-basecore-202302-head",
            repo_slug="microsoft/mu_basecore",
            stratum="exact_or_ast_post",
            normalized_text_hash="hash-post",
            manual_patch_state="patched-equivalent",
            verdict="ALREADY_PATCHED",
        ),
    ]


def test_divergent_patched_uncertain_is_abstained_not_confidently_wrong():
    assert harness.classify_outcome("patched-equivalent", "UNCERTAIN") == "abstained"
    assert not harness.is_confidently_wrong(
        "patched-equivalent", "UNCERTAIN", "high"
    )


def test_high_confidence_post_verdict_on_pre_patch_is_confidently_wrong():
    assert harness.classify_outcome("pre-patch", "ALREADY_PATCHED") == "incorrect"
    assert harness.is_confidently_wrong(
        "pre-patch", "ALREADY_PATCHED", "high"
    )


def test_rejected_candidate_is_excluded_from_classifier_denominators():
    rejected = target(
        target_id="loongson-like",
        repository_lineage_status="rejected",
        outcome="incorrect",
    )
    metrics = harness.compute_benchmark_metrics([rejected, target()])
    assert metrics["classifier_target_count"] == 1
    assert metrics["excluded_target_count"] == 1
    assert metrics["exact_or_ast_pre_recognition"]["total"] == 1


def test_repository_results_count_snapshots_as_one_repository():
    snapshots = [
        target(target_id="mu-pre", repo_slug="microsoft/mu_basecore"),
        target(
            target_id="mu-head",
            repo_slug="microsoft/mu_basecore",
            stratum="exact_or_ast_post",
            manual_patch_state="patched-equivalent",
            verdict="ALREADY_PATCHED",
        ),
    ]
    metrics = harness.compute_benchmark_metrics(snapshots)
    assert metrics["results_by_repository"]["distinct_repository_count"] == 1
    assert metrics["results_by_repository"]["repositories"][
        "microsoft/mu_basecore"
    ]["target_count"] == 2


def test_function_absent_is_excluded_from_patch_state_recognition():
    absent = target(
        target_id="absent",
        stratum="function_absent",
        verdict="NOT_APPLICABLE",
        confidence="high",
        outcome="incorrect",
    )
    metrics = harness.compute_benchmark_metrics([absent, target()])
    assert metrics["classifier_target_count"] == 1
    assert metrics["excluded_target_count"] == 1
    assert metrics["exact_or_ast_pre_recognition"]["total"] == 1


def test_pre_fix_head_snapshots_are_one_sequence_not_three_backports():
    """The correlated pre/fix/head triple must never be scored as three
    independent backport events."""
    metrics = harness.compute_benchmark_metrics(mu_sequence())
    backports = metrics["independent_backport_temporal_sequences"]
    assert backports["sequences_correctly_ordered"] == {
        "count": 1, "total": 1, "rate": 1.0,
    }
    assert backports["snapshot_classifications_correct"]["total"] == 3
    assert backports["fix_event_recognition"] == {
        "count": 1, "total": 1, "rate": 1.0,
    }
    # There is exactly one backport event; a "3/3 independent backports"
    # metric would mean sequences_correctly_ordered.total regressed to 3.
    assert backports["sequences_correctly_ordered"]["total"] == 1

    deprecated = metrics["independent_backport_recognition"]
    assert deprecated["deprecated"] is True
    assert deprecated["replaced_by"] == "independent_backport_temporal_sequences"
    assert deprecated["unit"] == "correlated snapshots of one backport event"
    assert deprecated["total"] == 3


def test_missed_fix_snapshot_fails_sequence_and_fix_event():
    metrics = harness.compute_benchmark_metrics(
        mu_sequence(fix_verdict="UNCERTAIN", fix_outcome="abstained")
    )
    backports = metrics["independent_backport_temporal_sequences"]
    assert backports["sequences_correctly_ordered"]["count"] == 0
    assert backports["snapshot_classifications_correct"] == {
        "count": 2, "total": 3, "rate": 0.6667,
    }
    assert backports["fix_event_recognition"]["count"] == 0


def test_duplicate_content_is_counted_once_in_unique_content_view():
    twins = [
        target(target_id="fork-a", repo_slug="a/edk2",
               normalized_text_hash="hash-shared"),
        target(target_id="fork-b", repo_slug="b/edk2",
               normalized_text_hash="hash-shared"),
    ]
    effective = harness.compute_benchmark_metrics(twins)[
        "dependence_and_cluster_structure"
    ]
    assert effective["raw_target_count"] == 2
    assert effective["unique_content_count"] == 1
    assert effective["distinct_repository_count"] == 2
    (cluster_targets,) = effective["duplicated_content_clusters"].values()
    assert cluster_targets == ["fork-a", "fork-b"]


def test_repository_cve_clusters_group_multiple_snapshots_of_one_repo():
    metrics = harness.compute_benchmark_metrics(mu_sequence())
    effective = metrics["dependence_and_cluster_structure"]
    cluster = effective["repository_cve_clusters"]["microsoft/mu_basecore/CVE-TEST"]
    assert cluster["target_count"] == 3
    assert effective["distinct_repository_count"] == 1
    assert effective["temporal_lineage_clusters"] == {
        "mu-basecore-release-202302/CVE-2023-45234": [
            "mu-basecore-202302-fix",
            "mu-basecore-202302-head",
            "mu-basecore-202302-pre",
        ],
    }
