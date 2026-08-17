"""Stage 2 semantic boundary: microsoft/mu_tiano_plus, CVE-2024-38797.

This is the INTENDED CONSERVATIVE BOUNDARY fixture. The parent ref already
contains the OOB-read guard (ALREADY_PATCHED); the later commit changes
control flow enough that AST-normalized matching correctly declines to
classify (UNCERTAIN).

If a change makes the post case classify as VULNERABLE or ALREADY_PATCHED,
that is overclassification unless the new evidence has been human-reviewed and
the fixture's expected_verdict deliberately updated (see
mock-supply-chain/stage2-real-candidates/README.md). UNCERTAIN matching its
expectation is a pass, including at the CLI exit-code level.
"""

from __future__ import annotations

import pytest

from conftest import MANIFESTS

from tianoshield_propagate.cli import main
from tianoshield_propagate.engine import run_manifest


@pytest.fixture(scope="module")
def report():
    return run_manifest(MANIFESTS["stage2-hashpe"])


def _by_id(report):
    return {t.id: t for t in report.targets}


def test_parent_ref_already_patched(report):
    t = _by_id(report)["mu-tiano-plus-parent"]
    assert t.verdict == "ALREADY_PATCHED"
    assert t.chosen_analyzer == "tree-sitter"
    assert t.confidence == "high"


def test_post_ref_stays_uncertain(report):
    t = _by_id(report)["mu-tiano-plus-post"]
    assert t.verdict == "UNCERTAIN"
    assert t.confidence == "low"
    # Guard against overclassification in either direction.
    assert t.verdict not in ("VULNERABLE", "ALREADY_PATCHED")


def test_uncertain_routes_to_manual_review(report):
    t = _by_id(report)["mu-tiano-plus-post"]
    assert "manual review" in t.recommended_human_action.lower()
    assert any("does not mean the target is safe" in l for l in t.limitations)


def test_uncertain_matching_expectation_is_a_pass(report):
    t = _by_id(report)["mu-tiano-plus-post"]
    assert t.expected_verdict == "UNCERTAIN"
    assert t.matches_expectation is True


def test_cli_exits_zero_for_expected_uncertain(capsys):
    assert main(["run", str(MANIFESTS["stage2-hashpe"]), "--no-color"]) == 0
