"""Contracts for the authentic Stage 2 downstream benchmark cohorts."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml

from conftest import REPO_ROOT
from tianoshield_propagate.analyzers.text import function_present
from tianoshield_propagate.engine import run_manifest
from tianoshield_propagate.manifest import read_manifest
from tianoshield_propagate.report import reports_to_json
from tianoshield_propagate.resolver import resolve_prepared_targets


BENCHMARK_ROOT = REPO_ROOT / "mock-supply-chain/stage2-downstream-benchmark"
PREPARATION_ROOT = (
    REPO_ROOT
    / "experiments/candidate-discovery/2026-07-downstream-candidates/preparation"
)
MANIFESTS = {
    "pixiefail": BENCHMARK_ROOT / "pixiefail/manifest.yaml",
    "hashpe": BENCHMARK_ROOT / "hashpe/manifest.yaml",
}
EXPECTED_VERDICTS = {
    "pixiefail": {
        "worproject-sdmmc-dev": "VULNERABLE",
        "timberland-sig-1.0-final": "VULNERABLE",
        "audk-stable-202311": "VULNERABLE",
        "mu-basecore-202302-pre": "VULNERABLE",
        "system76-vendor": "UNCERTAIN",
        "linuxboot-uefipayload": "UNCERTAIN",
        "macchiatobin-armada": "UNCERTAIN",
        "audk-master-divergent": "ALREADY_PATCHED",
        "mu-basecore-202302-fix": "ALREADY_PATCHED",
        "mu-basecore-202302-head": "ALREADY_PATCHED",
        "mu-basecore-release-202511": "ALREADY_PATCHED",
    },
    "hashpe": {
        "worproject-sdmmc-dev": "VULNERABLE",
        "timberland-sig-1.0-final": "VULNERABLE",
        "dasharo-main": "VULNERABLE",
        "system76-vendor": "VULNERABLE",
        "linuxboot-uefipayload": "VULNERABLE",
        "macchiatobin-armada": "VULNERABLE",
        "audk-master-divergent": "UNCERTAIN",
        "mu-basecore-release-202511": "UNCERTAIN",
        "audk-stable-202502": "UNCERTAIN",
    },
}


@pytest.fixture(scope="module", params=MANIFESTS)
def cohort(request):
    name = request.param
    manifest_path = MANIFESTS[name]
    manifest = read_manifest(manifest_path)
    return name, manifest_path, manifest, resolve_prepared_targets(manifest)


def test_manifest_resolves_every_prepared_vendor_file(cohort):
    name, _, manifest, resolved = cohort
    assert len(resolved) == len(EXPECTED_VERDICTS[name])
    assert {target.spec.id for target in resolved} == set(EXPECTED_VERDICTS[name])
    assert all(target.file.is_file() for target in resolved)
    assert all(target.file.is_relative_to(manifest.path.parent) for target in resolved)


def test_vendor_provenance_matches_preparation_records(cohort):
    name, _, _, resolved = cohort
    for target in resolved:
        spec = target.spec
        record_path = PREPARATION_ROOT / name / f"{spec.id}.preparation.json"
        record = json.loads(record_path.read_text())
        assert spec.repo == record["repository"]["url"]
        assert spec.ref == record["resolved_ref"]
        assert spec.source_path == record["source_path"]
        assert target.file == (REPO_ROOT / record["prepared_path"]).resolve()
        assert spec.original_source_url == (
            f"{spec.repo}/blob/{spec.ref}/{spec.source_path}"
        )


def test_every_vendor_ref_is_full_lowercase_sha(cohort):
    _, _, manifest, _ = cohort
    assert all(re.fullmatch(r"[0-9a-f]{40}", target.ref or "") for target in manifest.targets)


def test_every_prepared_source_contains_declared_function(cohort):
    _, _, manifest, resolved = cohort
    assert all(
        function_present(target.file.read_text(), manifest.patch.function)
        for target in resolved
    )


def test_expected_verdicts_match_reviewed_table(cohort):
    name, _, manifest, _ = cohort
    assert {target.id: target.expected_verdict for target in manifest.targets} == (
        EXPECTED_VERDICTS[name]
    )


def test_public_safe_rendering_preserves_remote_provenance_only(cohort):
    _, manifest_path, manifest, _ = cohort
    payload = reports_to_json([run_manifest(manifest_path)], public_safe=True)
    assert "/Users/" not in payload
    assert "/private/tmp" not in payload

    rendered_targets = json.loads(payload)[0]["targets"]
    expected_provenance = {
        target.id: (target.repo, target.ref, target.source_path)
        for target in manifest.targets
    }
    assert {
        target["id"]: (target["repo"], target["ref"], target["source_path"])
        for target in rendered_targets
    } == expected_provenance
    assert all(target["local_path"] is None for target in rendered_targets)


def test_ground_truth_is_present_for_every_vendor(cohort):
    _, manifest_path, _, _ = cohort
    data = yaml.safe_load(manifest_path.read_text())
    assert all(
        vendor["ground_truth"] in {"pre-patch", "patched-equivalent"}
        for vendor in data["vendors"]
    )
