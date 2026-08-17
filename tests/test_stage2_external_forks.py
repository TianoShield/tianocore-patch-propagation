"""Stage 2 discovery-negative fixtures: coreboot / edk2-platforms HEADs.

These external trees do not carry the affected functions at the checked refs.
NOT_APPLICABLE here is a target-discovery result with a caveat, not proof the
vulnerability is globally irrelevant — and it requires BOTH detectors to agree
on absence (the classifier's conservative absence-agreement rule).
"""

from __future__ import annotations

import pytest

from conftest import MANIFESTS

from tianoshield_propagate.engine import run_manifest


@pytest.mark.parametrize("case", ["stage2-forks-hashpe", "stage2-forks-pixiefail"])
def test_external_forks_not_applicable(case):
    report = run_manifest(MANIFESTS[case])
    assert len(report.targets) == 2
    for t in report.targets:
        assert t.verdict == "NOT_APPLICABLE"
        assert t.matches_expectation is True
        # Both detectors agreed on absence — recorded in all observations.
        assert [a.analyzer for a in t.analyzer_results] == ["text", "tree-sitter"]
        assert all(a.verdict == "NOT_APPLICABLE" for a in t.analyzer_results)
        assert t.chosen_analyzer == "text+tree-sitter"
        # Caveat wording present.
        assert any("does not prove" in l for l in t.limitations)
