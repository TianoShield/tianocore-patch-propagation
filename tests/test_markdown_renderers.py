"""Technical Markdown renderer: internal vs public-safe content."""

from __future__ import annotations

import pytest

from conftest import MANIFESTS

from tianoshield_propagate.engine import run_manifest
from tianoshield_propagate.render.markdown import render_markdown
from tianoshield_propagate.render.table import render_table
from tianoshield_propagate.report import sanitize_report


@pytest.fixture(scope="module")
def report():
    return run_manifest(MANIFESTS["stage2-kraxel"])


def test_internal_markdown_includes_fixture_fields(report):
    md = render_markdown([report])
    assert "kraxel-pre" in md
    assert "real-downstream-pre-fix-ref" in md       # semantic case
    assert "| Expected |" in md and "✅" in md        # expectation columns
    assert "**VULNERABLE**" in md and "**ALREADY_PATCHED**" in md
    assert "declared expectations met" in md


def test_public_safe_markdown_omits_fixture_fields(report):
    md = render_markdown([sanitize_report(report)], public_safe=True)
    assert "real-downstream-pre-fix-ref" not in md
    assert "| Expected |" not in md and "✅" not in md
    assert "kraxel/edk2@7c0ad2c33810ead45b7919f8f8d0e282dae52e71" in md
    assert "NetworkPkg/UefiPxeBcDxe/PxeBcDhcp6.c" in md
    assert "**VULNERABLE**" in md


def test_table_renders_without_expectations(report):
    import dataclasses
    stripped = dataclasses.replace(
        report,
        targets=[
            dataclasses.replace(t, expected_verdict=None, matches_expectation=None)
            for t in report.targets
        ],
    )
    table = render_table(stripped, color=False)
    assert "ALL EXPECTATIONS MET" not in table
    assert "MISMATCHES PRESENT" not in table
    assert "VULNERABLE" in table
