"""The v0.2 JSON report is the stable API: validate real emissions against
the committed JSON Schemas."""

from __future__ import annotations

import json

import jsonschema
import pytest
from referencing import Registry, Resource

from conftest import MANIFESTS, REPO_ROOT

from tianoshield_propagate.cli import main
from tianoshield_propagate.engine import run_manifest
from tianoshield_propagate.report import report_to_dict

SCHEMA_DIR = REPO_ROOT / "schema"


@pytest.fixture(scope="module")
def validators():
    report_schema = json.loads((SCHEMA_DIR / "report-v0.2.schema.json").read_text())
    list_schema = json.loads((SCHEMA_DIR / "report-list-v0.2.schema.json").read_text())
    registry = Registry().with_resources([
        (report_schema["$id"], Resource.from_contents(report_schema)),
        (list_schema["$id"], Resource.from_contents(list_schema)),
    ])
    return (
        jsonschema.Draft202012Validator(report_schema, registry=registry),
        jsonschema.Draft202012Validator(list_schema, registry=registry),
    )


@pytest.mark.parametrize(
    "case",
    ["stage2-kraxel", "stage2-hashpe", "stage1-synth", "stage15-pixiefail"],
)
def test_single_report_validates(validators, case):
    report_validator, _ = validators
    d = report_to_dict(run_manifest(MANIFESTS[case]))
    report_validator.validate(d)


def test_generated_at_is_utc_z_suffixed():
    d = report_to_dict(run_manifest(MANIFESTS["stage2-kraxel"]))
    assert d["generated_at"].endswith("Z")


def test_injectable_run_id_and_timestamp():
    r = run_manifest(
        MANIFESTS["stage2-kraxel"],
        run_id="fixed-id", generated_at="2026-06-09T00:00:00Z",
    )
    assert (r.run_id, r.generated_at) == ("fixed-id", "2026-06-09T00:00:00Z")


def test_all_analyzer_observations_recorded():
    r = run_manifest(MANIFESTS["stage2-kraxel"])
    for t in r.targets:
        names = [a.analyzer for a in t.analyzer_results]
        assert names == ["text", "tree-sitter"]


def test_summary_always_has_all_four_verdicts():
    d = report_to_dict(run_manifest(MANIFESTS["stage2-kraxel"]))
    assert set(d["summary"]) == {"VULNERABLE", "ALREADY_PATCHED", "NOT_APPLICABLE", "UNCERTAIN"}


def test_cli_array_emission_validates(validators, capsys):
    _, list_validator = validators
    rc = main([
        "run",
        str(MANIFESTS["stage2-kraxel"]),
        str(MANIFESTS["stage2-hashpe"]),
        "--json",
    ])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert isinstance(payload, list) and len(payload) == 2
    list_validator.validate(payload)
