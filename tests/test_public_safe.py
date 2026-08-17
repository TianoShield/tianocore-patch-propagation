"""Public-safe mode: no local-path leakage across all three output types;
sensitive JSON fields are nulled (not omitted) and the schema still validates."""

from __future__ import annotations

import json

import jsonschema
import pytest
from referencing import Registry, Resource

from conftest import MANIFESTS, REPO_ROOT, assert_no_private_paths

from tianoshield_propagate.cli import main
from tianoshield_propagate.engine import run_manifest
from tianoshield_propagate.render.advisory import render_advisories
from tianoshield_propagate.render.markdown import render_markdown
from tianoshield_propagate.report import reports_to_json, sanitize_report

KRAXEL = str(MANIFESTS["stage2-kraxel"])
HASHPE = str(MANIFESTS["stage2-hashpe"])


@pytest.fixture(scope="module")
def reports():
    # Run via absolute manifest paths, the worst case for leakage.
    return [run_manifest(KRAXEL), run_manifest(HASHPE)]


def test_public_safe_json(reports):
    payload = reports_to_json(reports, public_safe=True)
    assert_no_private_paths(payload)

    data = json.loads(payload)
    report_schema = json.loads((REPO_ROOT / "schema/report-v0.2.schema.json").read_text())
    registry = Registry().with_resource(
        report_schema["$id"], Resource.from_contents(report_schema),
    )
    validator = jsonschema.Draft202012Validator(report_schema, registry=registry)
    for d in data:
        validator.validate(d)
        # Nulled, not omitted.
        assert d["inputs"]["manifest_path"] is None
        assert d["inputs"]["upstream_pre"] is None
        assert d["inputs"]["upstream_post"] is None
        for t in d["targets"]:
            # Local paths AND fixture scaffolding nulled, not omitted.
            for key in ("local_path", "semantic_case", "expected_verdict", "matches_expectation"):
                assert key in t and t[key] is None
            # Provenance preserved.
            assert t["repo"] and t["ref"] and t["source_path"]


def test_non_public_safe_json_keeps_local_paths(reports):
    data = json.loads(reports_to_json(reports))
    assert all(t["local_path"] for d in data for t in d["targets"])


def test_public_safe_technical_markdown(reports):
    md = render_markdown([sanitize_report(r) for r in reports], public_safe=True)
    assert_no_private_paths(md)


def test_public_safe_advisory_markdown(reports):
    adv = render_advisories([sanitize_report(r) for r in reports], public_safe=True)
    assert_no_private_paths(adv)


def test_public_safe_stdout_table_has_no_fixture_scaffolding(capsys):
    rc = main(["run", KRAXEL, "--public-safe", "--no-color"])
    assert rc == 0
    table = capsys.readouterr().out
    assert_no_private_paths(table)
    # No fixture/test scaffolding in the shareable table.
    for forbidden in ("semantic case", "expected", "ok?", "real-downstream",
                      "kraxel-pre", "kraxel-post"):
        assert forbidden not in table, f"fixture leak in public-safe table: {forbidden!r}"
    # Public target identity and provenance instead.
    assert "kraxel/edk2@7c0ad2c33810ead45b7919f8f8d0e282dae52e71" in table
    assert "NetworkPkg/UefiPxeBcDxe/PxeBcDhcp6.c" in table
    assert "VULNERABLE" in table and "ALREADY_PATCHED" in table


def test_public_safe_table_fallback_without_repo_metadata(capsys):
    rc = main(["run", str(MANIFESTS["stage1-synth"]), "--public-safe", "--no-color"])
    assert rc == 0
    table = capsys.readouterr().out
    assert_no_private_paths(table)
    assert "(local prepared input)" in table


def test_cli_public_safe_end_to_end(tmp_path, capsys):
    out_json = tmp_path / "report.json"
    out_md = tmp_path / "report.md"
    out_adv = tmp_path / "advisory.md"
    rc = main([
        "run", KRAXEL,
        "--public-safe", "--no-color",
        "--write-json", str(out_json),
        "--write-markdown", str(out_md),
        "--write-advisory", str(out_adv),
    ])
    assert rc == 0
    assert_no_private_paths(capsys.readouterr().out)  # table on stdout
    for artifact in (out_json, out_md, out_adv):
        assert_no_private_paths(artifact.read_text())
    # Fixture-only strings absent from all shareable Markdown artifacts.
    for artifact in (out_md, out_adv):
        text = artifact.read_text()
        for forbidden in ("semantic case", "real-downstream", "kraxel-pre", "kraxel-post"):
            assert forbidden not in text, f"fixture leak in {artifact.name}: {forbidden!r}"
