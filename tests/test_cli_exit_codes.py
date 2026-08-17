"""CLI exit-code contract (future CI/bot layers rely on this):

0 = success — all declared expectations met, or none declared.
    UNCERTAIN verdicts alone never cause a non-zero exit.
1 = at least one declared expectation mismatched.
2 = manifest/IO/usage error.
"""

from __future__ import annotations

import shutil

from conftest import MANIFESTS

from tianoshield_propagate.cli import main

KRAXEL = MANIFESTS["stage2-kraxel"]


def _copy_case(tmp_path, src_manifest):
    case_dir = src_manifest.parent
    dst = tmp_path / case_dir.name
    shutil.copytree(case_dir, dst)
    return dst / src_manifest.name


def test_valid_manifest_exits_zero(capsys):
    assert main(["run", str(KRAXEL), "--no-color"]) == 0


def test_expectation_mismatch_exits_one(tmp_path, capsys):
    manifest = _copy_case(tmp_path, KRAXEL)
    manifest.write_text(
        manifest.read_text().replace(
            "expected_verdict: VULNERABLE", "expected_verdict: ALREADY_PATCHED", 1,
        )
    )
    assert main(["run", str(manifest), "--no-color"]) == 1


def test_missing_manifest_exits_two(capsys):
    assert main(["run", str(KRAXEL.parent / "nope.yaml")]) == 2
    assert "error:" in capsys.readouterr().err


def test_malformed_manifest_exits_two(tmp_path, capsys):
    bad = tmp_path / "manifest.yaml"
    bad.write_text("patch: {id: x, function: f}\n")  # no upstream, no vendors
    assert main(["run", str(bad)]) == 2
    assert "error:" in capsys.readouterr().err


def test_expected_uncertain_exits_zero(capsys):
    assert main(["run", str(MANIFESTS["stage2-hashpe"]), "--no-color"]) == 0


def test_no_expectations_exits_zero_regardless_of_verdicts(tmp_path, capsys):
    manifest = _copy_case(tmp_path, MANIFESTS["stage2-hashpe"])
    text = "\n".join(
        l for l in manifest.read_text().splitlines()
        if "expected_verdict" not in l and not l.strip().startswith("#")
    )
    manifest.write_text(text)
    assert main(["run", str(manifest), "--no-color"]) == 0
