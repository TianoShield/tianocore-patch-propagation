"""Advisory artifact: required policy sections, labels, and claim hygiene."""

from __future__ import annotations

import pytest

from conftest import MANIFESTS

from tianoshield_propagate.engine import run_manifest
from tianoshield_propagate.render.advisory import render_advisory
from tianoshield_propagate.report import sanitize_report

REQUIRED_SECTIONS = [
    "## Summary",
    "## Evidence",
    "## Confidence",
    "## Recommended human action",
    "## Limitations and uncertainty",
]


@pytest.fixture(scope="module")
def kraxel_advisory():
    return render_advisory(run_manifest(MANIFESTS["stage2-kraxel"]))


@pytest.fixture(scope="module")
def hashpe_advisory():
    return render_advisory(run_manifest(MANIFESTS["stage2-hashpe"]))


def test_required_sections_present(kraxel_advisory):
    for section in REQUIRED_SECTIONS:
        assert section in kraxel_advisory, f"missing required section {section!r}"


def test_required_labels_present(kraxel_advisory):
    assert "`advisory_only`" in kraxel_advisory
    assert "`human_review_required`" in kraxel_advisory
    assert "no patch was submitted and no external notification was sent" in kraxel_advisory


def test_header_metadata(kraxel_advisory):
    assert "CVE-2023-45234" in kraxel_advisory
    assert "PxeBcHandleDhcp6Offer" in kraxel_advisory
    assert "run `" in kraxel_advisory  # run_id traceability


def test_uncertain_routes_to_manual_review(hashpe_advisory):
    assert "Manual review required" in hashpe_advisory
    assert "should not be treated as safe" in hashpe_advisory


def test_not_applicable_is_explicitly_file_scoped():
    text = render_advisory(run_manifest(MANIFESTS["stage15-pixiefail"]))
    assert "`NOT_APPLICABLE` is file-scoped" in text
    assert "Repository-wide absence" in text


def test_no_forbidden_claims(kraxel_advisory, hashpe_advisory):
    for text in (kraxel_advisory, hashpe_advisory):
        # Exploitability may only appear in negated/limitation phrasing.
        for line in text.splitlines():
            if "exploitab" in line.lower():
                assert "not" in line.lower(), f"unguarded exploitability claim: {line!r}"
        assert "exploitability confirmed" not in text.lower()
        # No acceptance/notification claims.
        assert "maintainer accepted" not in text.lower()
        assert "vendor notified" not in text.lower()


def test_public_safe_advisory_omits_fixture_fields():
    report = sanitize_report(run_manifest(MANIFESTS["stage2-kraxel"]))
    adv = render_advisory(report, public_safe=True)
    assert "real-downstream-pre-fix-ref" not in adv  # semantic_case
    assert "| Expected |" not in adv                 # expected_verdict column
    assert "kraxel/edk2@7c0ad2c33810ead45b7919f8f8d0e282dae52e71" in adv
    assert "https://github.com/tianocore/edk2/pull/5352" in adv


def test_local_prepared_input_fallback_without_repo_metadata():
    report = sanitize_report(run_manifest(MANIFESTS["stage1-synth"]))
    adv = render_advisory(report, public_safe=True)
    assert "(local prepared input)" in adv
