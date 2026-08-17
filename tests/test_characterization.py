"""Characterization tests pinning Stage 1 / 1.5 verdict behavior.

These pin the behavior verified before the packaging refactor. Every vendor
with a declared expected_verdict must keep producing exactly that verdict.

Note: UNCERTAIN matching its expectation is a PASS — it is the engine's
conservative "manual review required" outcome, not a failure mode.
"""

from __future__ import annotations

import pytest

from conftest import MANIFESTS

from tianoshield_propagate.engine import run_manifest


def _targets(report):
    return {t.id: t for t in report.targets}


@pytest.mark.parametrize(
    "case",
    ["stage1-synth", "stage1-pixiefail", "stage15-hashpe", "stage15-pixiefail"],
)
def test_all_expectations_met(case):
    report = run_manifest(MANIFESTS[case])
    for t in report.targets:
        assert t.expected_verdict is not None, f"{case}:{t.id} fixture must declare expected_verdict"
        assert t.verdict == t.expected_verdict, (
            f"{case}:{t.id} expected {t.expected_verdict}, got {t.verdict}"
        )


def test_stage1_synthesized_verdicts():
    t = _targets(run_manifest(MANIFESTS["stage1-synth"]))
    assert t["verbatim-vulnerable"].verdict == "VULNERABLE"
    assert t["renamed-vulnerable"].verdict == "VULNERABLE"
    assert t["renamed-vulnerable"].chosen_analyzer == "tree-sitter"
    assert t["reordered-vulnerable"].verdict == "VULNERABLE"


def test_stage1_pixiefail_uncertain_is_a_pass():
    t = _targets(run_manifest(MANIFESTS["stage1-pixiefail"]))
    assert t["renamed-vulnerable"].verdict == "VULNERABLE"
    assert t["extra-statement"].verdict == "UNCERTAIN"
    assert t["extra-statement"].matches_expectation is True


@pytest.mark.parametrize("case", ["stage15-hashpe", "stage15-pixiefail"])
def test_stage15_backport_and_absence(case):
    t = _targets(run_manifest(MANIFESTS[case]))
    assert t["backport-twin"].verdict == "ALREADY_PATCHED"
    assert t["function-absent"].verdict == "NOT_APPLICABLE"
