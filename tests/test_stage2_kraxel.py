"""Stage 2 clean replay: kraxel/edk2, CVE-2023-45234 (PixieFail Bug #6).

The first clean non-absence Stage 2 case — a real downstream/mirror ref pair.
Protects the engine's core value path: identifier-insensitive AST matching of
a full downstream file against prepared upstream pre/post shims.
"""

from __future__ import annotations

import time

import pytest

from conftest import MANIFESTS

from tianoshield_propagate.engine import run_manifest


@pytest.fixture(scope="module")
def report():
    start = time.monotonic()
    r = run_manifest(MANIFESTS["stage2-kraxel"])
    elapsed = time.monotonic() - start
    assert elapsed < 5, f"kraxel replay took {elapsed:.1f}s; expected well under 5s"
    return r


def _by_id(report):
    return {t.id: t for t in report.targets}


def test_pre_ref_is_vulnerable(report):
    t = _by_id(report)["kraxel-pre"]
    assert t.verdict == "VULNERABLE"
    assert t.chosen_analyzer == "tree-sitter"
    assert t.confidence == "high"
    assert any("AST-normalized match" in e for e in t.evidence)
    assert t.matches_expectation is True


def test_post_ref_is_already_patched(report):
    t = _by_id(report)["kraxel-post"]
    assert t.verdict == "ALREADY_PATCHED"
    assert t.chosen_analyzer == "tree-sitter"
    assert t.confidence == "high"
    assert t.matches_expectation is True


def test_provenance_carried_into_report(report):
    t = _by_id(report)["kraxel-pre"]
    assert t.repo == "https://github.com/kraxel/edk2"
    assert t.ref == "7c0ad2c33810ead45b7919f8f8d0e282dae52e71"
    assert t.source_path == "NetworkPkg/UefiPxeBcDxe/PxeBcDhcp6.c"


def test_summary(report):
    assert report.summary == {
        "VULNERABLE": 1, "ALREADY_PATCHED": 1, "NOT_APPLICABLE": 0, "UNCERTAIN": 0,
    }
